"""Tests for the containerized demo receiver configuration and flags."""

from __future__ import annotations

import http.client
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import closing
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCKER_DIR = ROOT / "tools" / "docker"
DOCKERFILE = DOCKER_DIR / "receiver.Dockerfile"
COMPOSE_FILE = DOCKER_DIR / "compose.yml"
ENV_EXAMPLE = DOCKER_DIR / ".env.example"
DEPENDABOT_FILE = ROOT / ".github" / "dependabot.yml"
RECEIVER_SCRIPT = ROOT / "tools" / "reference_receiver.py"


def _free_port() -> int:
    with closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


class DockerReceiverConfigTests(unittest.TestCase):
    def test_dockerfile_pins_digest_and_uses_non_root_user(self) -> None:
        text = DOCKERFILE.read_text(encoding="utf-8")
        self.assertRegex(
            text,
            r"(?m)^FROM\s+python:3\.\d+-slim@sha256:[0-9a-f]{64}\s*$",
        )
        self.assertRegex(text, r"(?m)^USER\s+(?!root\b)\S+")
        self.assertIn("EXPOSE 8443", text)
        self.assertIn("VOLUME", text)
        self.assertIn("HEALTHCHECK", text)
        self.assertIn("reference_receiver.py", text)

    def test_compose_file_uses_env_tokens_and_healthcheck(self) -> None:
        text = COMPOSE_FILE.read_text(encoding="utf-8")
        self.assertIn("tools/docker/receiver.Dockerfile", text)
        self.assertIn("${AC_RECEIVER_TOKEN", text)
        self.assertIn("${AC_RECEIVER_OPERATOR_TOKEN", text)
        self.assertIn("8443:8443", text)
        self.assertIn("/healthz", text)
        self.assertIn("--allow-insecure-http", text)

    def test_env_example_has_no_hardcoded_tokens(self) -> None:
        text = ENV_EXAMPLE.read_text(encoding="utf-8")
        self.assertIn("openssl rand -hex 32", text)
        self.assertRegex(text, r"(?m)^AC_RECEIVER_TOKEN=\s*$")
        self.assertRegex(text, r"(?m)^AC_RECEIVER_OPERATOR_TOKEN=\s*$")

    def test_dependabot_tracks_tools_docker(self) -> None:
        text = DEPENDABOT_FILE.read_text(encoding="utf-8")
        self.assertRegex(
            text,
            r"package-ecosystem:\s*docker\s+directory:\s*/tools/docker\b",
        )

    def test_receiver_healthz_with_demo_flags(self) -> None:
        port = _free_port()
        env = dict(os.environ)
        env["AC_RECEIVER_TOKEN"] = "a" * 32
        env["AC_RECEIVER_OPERATOR_TOKEN"] = "b" * 32
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "anchors.sqlite3"
            proc = subprocess.Popen(
                [
                    sys.executable,
                    "-u",
                    str(RECEIVER_SCRIPT),
                    "--listen",
                    "127.0.0.1",
                    "--port",
                    str(port),
                    "--database",
                    str(db_path),
                    "--allow-insecure-http",
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                env=env,
            )
            try:
                deadline = time.monotonic() + 10
                status = 0
                payload: dict[str, object] = {}
                while time.monotonic() < deadline and proc.poll() is None:
                    try:
                        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
                        try:
                            conn.request("GET", "/healthz")
                            resp = conn.getresponse()
                            status = resp.status
                            payload = json.loads(resp.read() or b"{}")
                            if status == 200:
                                break
                        finally:
                            conn.close()
                    except (OSError, ValueError, http.client.HTTPException):
                        time.sleep(0.1)
                self.assertEqual(status, 200)
                self.assertEqual(payload.get("status"), "ok")
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
                if proc.stdout is not None:
                    proc.stdout.close()


if __name__ == "__main__":
    unittest.main()
