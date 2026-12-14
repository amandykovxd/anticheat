#!/usr/bin/env python3
"""Run the whole telemetry pipeline locally in under a minute, no Windows needed.

The demo starts every component on this machine and tears it down again:

1. tools/reference_receiver.py on 127.0.0.1 over plaintext HTTP
    (--allow-insecure-http; local demonstration only, never a deployment);
2. the harmless suspicious fixture for this platform, a process that holds an
    anonymous executable mapping it never executes;
3. the built collector, scanning the fixture for a bounded time;
4. tools/telemetry_shipper.py --once, delivering the hash-chained log;
5. tools/verify_log.py, checking the chain offline.

It then compares the receiver's session anchor with the local log head and
prints a short summary. Endpoint and operator tokens are random, exist only in
the child processes' environments, and every temporary file is removed on exit.

Usage:
    python3 tools/demo.py --collector build/anticheat
"""

from __future__ import annotations

import argparse
import collections
import json
import os
import secrets
import select
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import http.client
from contextlib import closing
from pathlib import Path
from typing import Any, Dict, List, Optional

TOOLS = Path(__file__).resolve().parent
ENDPOINT_TOKEN_ENV = "AC_DEMO_ENDPOINT_TOKEN"
OPERATOR_TOKEN_ENV = "AC_DEMO_OPERATOR_TOKEN"
COLLECTOR_ID = "five-minute-demo"
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")

PLATFORMS = {
    "darwin": {
        "name": "macOS",
        "fixture": [
            TOOLS / "macos_suspicious_fixture.py",
            "--mode",
            "rx",
            "--duration",
            "60",
        ],
        "finding": "executable_region_anomaly",
    },
    "linux": {
        "name": "Linux",
        "fixture": [TOOLS / "linux_suspicious_fixture.py"],
        "finding": "linux_suspicious_executable_mapping",
    },
}


class DemoError(RuntimeError):
    """A step of the demo failed; the message says which one."""


def _platform() -> Dict[str, Any]:
    key = "linux" if sys.platform.startswith("linux") else sys.platform
    if key not in PLATFORMS:
        raise DemoError(
            f"unsupported platform {sys.platform!r}; the demo runs on macOS and Linux"
        )
    return PLATFORMS[key]


def _free_port() -> int:
    with closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def _http(
    port: int, path: str, token: Optional[str] = None
) -> "tuple[int, Dict[str, Any]]":
    # http.client talks to loopback directly; urllib would consult the
    # system proxy configuration, which differs between machines.
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    headers = {} if token is None else {"Authorization": f"Bearer {token}"}
    try:
        connection.request("GET", path, headers=headers)
        response = connection.getresponse()
        body = response.read()
        return response.status, json.loads(body or b"{}")
    finally:
        connection.close()


def _stop(process: Optional["subprocess.Popen[Any]"]) -> None:
    if process is None:
        return
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
    for stream in (process.stdin, process.stdout, process.stderr):
        if stream is not None:
            stream.close()


def _tail(path: Path, lines: int = 10) -> str:
    try:
        return "\n".join(
            path.read_text(encoding="utf-8", errors="replace").splitlines()[-lines:]
        )
    except OSError:
        return ""


class Demo:
    def __init__(self, arguments: argparse.Namespace, workspace: Path):
        self.arguments = arguments
        self.workspace = workspace
        self.platform = _platform()
        self.endpoint_token = secrets.token_urlsafe(32)
        self.operator_token = secrets.token_urlsafe(32)
        self.environment = dict(os.environ)
        self.environment[ENDPOINT_TOKEN_ENV] = self.endpoint_token
        self.environment[OPERATOR_TOKEN_ENV] = self.operator_token
        self.environment["PYTHONDONTWRITEBYTECODE"] = "1"
        # The shipper uses urllib, which honours proxy settings; loopback
        # traffic in this demo must never go through a proxy.
        for name in ("NO_PROXY", "no_proxy"):
            self.environment[name] = "127.0.0.1,localhost"
        self.log_path = workspace / "events.jsonl"
        self.receiver: Optional["subprocess.Popen[Any]"] = None
        self.fixture: Optional["subprocess.Popen[str]"] = None
        self.collector: Optional["subprocess.Popen[Any]"] = None
        self.port = 0

    def close(self) -> None:
        for process in (self.collector, self.fixture, self.receiver):
            _stop(process)

    def step(self, message: str) -> None:
        print(f"==> {message}", flush=True)

    # Receiver ---------------------------------------------------------------

    def start_receiver(self) -> None:
        receiver_log = self.workspace / "receiver.log"
        for _attempt in range(3):
            self.port = _free_port()
            with open(receiver_log, "ab") as output:
                self.receiver = subprocess.Popen(
                    [
                        sys.executable,
                        "-u",
                        str(TOOLS / "reference_receiver.py"),
                        "--database",
                        str(self.workspace / "receiver.sqlite3"),
                        "--listen",
                        "127.0.0.1",
                        "--port",
                        str(self.port),
                        "--token-env",
                        ENDPOINT_TOKEN_ENV,
                        "--operator-token-env",
                        OPERATOR_TOKEN_ENV,
                        "--allow-insecure-http",
                    ],
                    stdin=subprocess.DEVNULL,
                    stdout=output,
                    stderr=subprocess.STDOUT,
                    env=self.environment,
                )
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline and self.receiver.poll() is None:
                try:
                    status, body = _http(self.port, "/healthz")
                    if status == 200 and body.get("status") == "ok":
                        return
                except (OSError, ValueError, http.client.HTTPException):
                    pass
                time.sleep(0.1)
            # Most likely another process took the port between probe and bind.
            exit_code = self.receiver.poll()
            _stop(self.receiver)
            self.receiver = None
            with open(receiver_log, "ab") as output:
                output.write(
                    f"[demo] attempt on port {self.port} failed; "
                    f"receiver exit code {exit_code}\n".encode()
                )
        raise DemoError(f"receiver did not become healthy:\n{_tail(receiver_log)}")

    # Fixture and collector --------------------------------------------------

    def start_fixture(self) -> Dict[str, Any]:
        command = [sys.executable] + [str(part) for part in self.platform["fixture"]]
        self.fixture = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=self.environment,
        )
        assert self.fixture.stdout is not None
        ready, _, _ = select.select([self.fixture.stdout], [], [], 10)
        line = self.fixture.stdout.readline() if ready else ""
        if not line:
            _stop(self.fixture)
            raise DemoError("suspicious fixture did not report its identity")
        identity = json.loads(line)
        if not isinstance(identity.get("pid"), int):
            raise DemoError("suspicious fixture reported an invalid identity")
        return identity

    def run_collector(self, pid: int) -> None:
        collector_output = self.workspace / "collector.out"
        with open(collector_output, "wb") as output:
            self.collector = subprocess.Popen(
                [
                    str(self.arguments.collector),
                    "--pid",
                    str(pid),
                    "--interval-ms",
                    "1000",
                    "--quiet",
                    "--log",
                    str(self.log_path),
                ],
                stdin=subprocess.DEVNULL,
                stdout=output,
                stderr=subprocess.STDOUT,
                env=self.environment,
            )
        try:
            self.collector.wait(timeout=self.arguments.duration)
        except subprocess.TimeoutExpired:
            self.collector.send_signal(signal.SIGTERM)
            try:
                self.collector.wait(timeout=10)
            except subprocess.TimeoutExpired as error:
                raise DemoError("collector did not stop after SIGTERM") from error
        else:
            raise DemoError(
                f"collector exited early with status {self.collector.returncode}:\n"
                f"{_tail(collector_output)}"
            )
        if self.collector.returncode != 0:
            raise DemoError(
                f"collector exited with status {self.collector.returncode}:\n"
                f"{_tail(collector_output)}"
            )
        if not self.log_path.is_file():
            raise DemoError("collector did not write a log")

    # Shipping and verification ----------------------------------------------

    def ship(self) -> Dict[str, Any]:
        spool = self.workspace / "spool.sqlite3"
        result = subprocess.run(
            [
                sys.executable,
                str(TOOLS / "telemetry_shipper.py"),
                "--log",
                str(self.log_path),
                "--spool",
                str(spool),
                "--endpoint",
                f"http://127.0.0.1:{self.port}",
                "--collector-id",
                COLLECTOR_ID,
                "--token-env",
                ENDPOINT_TOKEN_ENV,
                "--allow-insecure-http",
                "--once",
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=30,
            env=self.environment,
            check=False,
        )
        if result.returncode != 0:
            raise DemoError(
                f"shipper exited with status {result.returncode}: {result.stderr.strip()}"
            )
        cycle = json.loads(result.stdout.strip().splitlines()[-1])
        if cycle.get("pending_batches") != 0:
            raise DemoError(f"shipper left undelivered batches: {cycle}")
        with closing(sqlite3.connect(str(spool))) as connection:
            rows = connection.execute(
                "SELECT server_session_id FROM local_sessions"
                " WHERE server_session_id IS NOT NULL"
            ).fetchall()
        if len(rows) != 1:
            raise DemoError(f"expected one registered session, found {len(rows)}")
        cycle["session_id"] = rows[0][0]
        return cycle

    def verify(self) -> str:
        result = subprocess.run(
            [sys.executable, str(TOOLS / "verify_log.py"), str(self.log_path)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=30,
            env=self.environment,
            check=False,
        )
        if result.returncode != 0 or "integrity: OK" not in result.stdout:
            raise DemoError(
                f"verify_log.py reported a problem:\n{result.stdout}{result.stderr}"
            )
        return "OK"

    # Orchestration ----------------------------------------------------------

    def run(self) -> int:
        platform = self.platform
        print(
            f"anticheat telemetry demo ({platform['name']}). The receiver serves "
            "plaintext HTTP on loopback for this demo only; deployments use TLS."
        )

        self.step("starting reference receiver with fresh endpoint and operator tokens")
        self.start_receiver()

        self.step(
            "starting harmless suspicious fixture (anonymous executable mapping, never executed)"
        )
        identity = self.start_fixture()

        self.step(
            f"scanning fixture pid {identity['pid']} for {self.arguments.duration:g} s"
        )
        self.run_collector(identity["pid"])

        self.step("shipping the log to the receiver")
        cycle = self.ship()

        self.step("verifying the hash chain offline")
        integrity = self.verify()

        events: List[Dict[str, Any]] = [
            json.loads(line)
            for line in self.log_path.read_text(encoding="utf-8").splitlines()
            if line
        ]
        findings = [
            event for event in events if event.get("event") == platform["finding"]
        ]
        if not findings:
            raise DemoError(f"collector did not report {platform['finding']}")

        session_id = cycle["session_id"]
        status, session = _http(
            self.port, f"/v1/sessions/{session_id}", self.endpoint_token
        )
        if status != 200:
            raise DemoError(f"session lookup failed with HTTP {status}: {session}")
        if session.get("last_event_seq") != events[-1]["seq"]:
            raise DemoError("receiver did not acknowledge every logged event")
        if session.get("chain_head") != events[-1]["chain"]:
            raise DemoError("receiver chain anchor does not match the local log head")

        decisions_path = f"/v1/sessions/{session_id}/decisions"
        refused, _ = _http(self.port, decisions_path, self.endpoint_token)
        if refused != 403:
            raise DemoError(
                f"endpoint token was not refused on an operator route ({refused})"
            )
        status, decisions = _http(self.port, decisions_path, self.operator_token)
        if status != 200:
            raise DemoError(f"operator decision lookup failed with HTTP {status}")

        severities = collections.Counter(event.get("severity") for event in events)
        ordered = sorted(
            severities,
            key=lambda name: (
                SEVERITY_ORDER.index(name) if name in SEVERITY_ORDER else 99
            ),
        )
        first = findings[0]
        details = first.get("details", {})

        print()
        print("Summary")
        print(
            f"  events logged      {len(events)} ("
            + ", ".join(f"{name}={severities[name]}" for name in ordered)
            + ")"
        )
        print(
            f"  suspicious finding {first['severity']} {first['event']} pid={first['pid']}"
            f" address={details.get('address')} anonymous={details.get('anonymous')}"
            f" ({len(findings)} scan(s))"
        )
        print(
            f"  shipped            {cycle['records_spooled']} records in "
            f"{cycle['batches_delivered']} batch(es), pending={cycle['pending_batches']}"
        )
        print(
            f"  receiver session   {session_id} state={session['state']}"
            f" last_event_seq={session['last_event_seq']}"
            f" heartbeat_seq={session['last_heartbeat_seq']}"
        )
        print(
            f"  anchor             chain_head {session['chain_head'][:16]}... matches local log"
        )
        print(
            f"  operator route     endpoint token refused (403); operator token sees "
            f"{len(decisions.get('decisions', []))} correlation decision(s)"
        )
        print(f"  integrity: {integrity}")
        return 0


def _parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run collector, receiver, shipper and verifier end to end on "
        "loopback (macOS or Linux)."
    )
    parser.add_argument(
        "--collector",
        type=Path,
        required=True,
        help="path to the built collector, for example build/anticheat",
    )
    parser.add_argument(
        "--duration",
        type=float,
        default=3.0,
        help="seconds to run the collector against the fixture (default 3, max 20)",
    )
    parser.add_argument(
        "--keep",
        action="store_true",
        help="keep the working directory (log, spool, receiver database) for inspection",
    )
    arguments = parser.parse_args()
    if not 1.0 <= arguments.duration <= 20.0:
        parser.error("--duration must be between 1 and 20 seconds")
    arguments.collector = arguments.collector.resolve()
    if not arguments.collector.is_file() or not os.access(
        str(arguments.collector), os.X_OK
    ):
        parser.error(f"collector is not an executable file: {arguments.collector}")
    return arguments


def main() -> int:
    arguments = _parse_arguments()
    started = time.monotonic()
    if arguments.keep:
        workspace = Path(tempfile.mkdtemp(prefix="anticheat-demo-"))
        context: Any = None
    else:
        context = tempfile.TemporaryDirectory(prefix="anticheat-demo-")
        workspace = Path(context.name)
    demo: Optional[Demo] = None
    try:
        demo = Demo(arguments, workspace)
        status = demo.run()
    except (DemoError, OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"demo failed: {error}", file=sys.stderr)
        status = 1
    except KeyboardInterrupt:
        print("demo interrupted", file=sys.stderr)
        status = 130
    finally:
        if demo is not None:
            demo.close()
        if context is not None:
            context.cleanup()
    if arguments.keep:
        print(f"  artifacts kept in {workspace}")
    if status == 0:
        print(f"  completed in {time.monotonic() - started:.1f} s")
    return status


if __name__ == "__main__":
    raise SystemExit(main())
