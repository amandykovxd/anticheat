#!/usr/bin/env python3
"""Run the Windows collector with a server challenge and check what it attests.

The C tests call ac_collector_attest directly. Only the built executable shows
that the challenge is answered for the manifest that was loaded, and only the
receiver shows that the answer is one it accepts.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

# This file's directory is on sys.path; test_transport adds tools/ to it.
from test_transport import DirectStoreClient, attested_manifest
from manifest_tool import (
    ManifestEntry,
    ed25519_public_key,
    render_body,
    sign_manifest,
)
from reference_receiver import ExpectedManifest, ReceiverError, ReceiverStore
from telemetry_shipper import TelemetryShipper, TransportSpool


COLLECTOR_ID = "windows-ci"
SIGNING_SEED = bytes(range(32))
BUILD_ID = "cd" * 32
EXIT_ACCESS_DENIED = 5


def start_target(pointer_bytes: int) -> subprocess.Popen[str]:
    """Start an idle process of the collector's architecture."""
    directory = "SysWOW64" if pointer_bytes == 4 else "System32"
    target = subprocess.Popen(
        [
            str(Path(os.environ["WINDIR"]) / directory / "cmd.exe"),
            "/d",
            "/k",
            "echo ready",
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    assert target.stdout is not None
    target.stdout.readline()  # The loader is done once the shell prints.
    return target


def collector_identity(collector: Path) -> tuple[str, str, str]:
    """The values an operator registers with --trusted-collector."""
    values: dict[str, str] = {}
    for option in ("--version", "--print-attestation-digest"):
        output = subprocess.run(
            [str(collector), option],
            check=True,
            capture_output=True,
            text=True,
            timeout=60,
        ).stdout
        values.update(
            line.split("=", 1) for line in output.splitlines() if "=" in line
        )
    return (
        values["collector_file_sha256"],
        values["collector_expected_mapped_sha256"],
        values["collector_version"],
    )


def write_manifest(path: Path, sequence: int) -> dict[str, Any]:
    """Sign a manifest and return the identity the collector should attest."""
    now = int(time.time())
    data = sign_manifest(
        render_body(
            "windows-ci",
            BUILD_ID,
            sequence,
            now - 3600,
            now + 3600,
            [ManifestEntry("module", "00" * 32, "unused.dll")],
        ),
        SIGNING_SEED,
    )
    path.write_bytes(data)
    return attested_manifest(
        "ac-manifest-v2", sequence, BUILD_ID, hashlib.sha256(data).hexdigest()
    )


def deliver(store: ReceiverStore, directory: Path, lines: list[bytes]) -> str | None:
    """Ship records to the receiver; returns its error code, if any."""
    log = directory / "shipped.jsonl"
    spool = TransportSpool(directory / "spool.sqlite3", log, COLLECTOR_ID)
    shipper = TelemetryShipper(spool, DirectStoreClient(store))
    try:
        # The shipper can read the first record before the collector's first
        # answer, and then has to wait for the answer before it registers.
        for part in (lines[:1], lines[1:]):
            with log.open("ab") as output:
                output.write(b"".join(line + b"\n" for line in part))
            spool.ingest_available()
            shipper.flush()
    except ReceiverError as error:
        return error.code
    return None


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--collector", type=Path, required=True)
    parser.add_argument("--pointer-bytes", type=int, choices=(4, 8), required=True)
    arguments = parser.parse_args()

    with tempfile.TemporaryDirectory(prefix="anticheat-attested-") as temporary:
        root = Path(temporary)
        current = write_manifest(root / "current.manifest", 7)
        older = write_manifest(root / "older.manifest", 6)
        unsigned_data = b"ac-manifest-v1\nmodule " + b"00" * 32 + b" unused.dll\n"
        (root / "unsigned.manifest").write_bytes(unsigned_data)
        unsigned = attested_manifest(
            "ac-manifest-v1", sha256=hashlib.sha256(unsigned_data).hexdigest()
        )
        store = ReceiverStore(
            root / "receiver.sqlite3",
            trusted_collectors={COLLECTOR_ID: collector_identity(arguments.collector)},
            expected_manifests={COLLECTOR_ID: ExpectedManifest(7, BUILD_ID)},
        )

        key = ["--manifest-public-key", ed25519_public_key(SIGNING_SEED).hex()]
        signed = ["--manifest", str(root / "current.manifest"), *key]
        missing = "collector_attestation_manifest_missing"
        # Name, manifest options, exit code, attested identity, receiver's error
        # code. The receiver applies its manifest policy only to a response it
        # could recompute, so a policy code also proves that the answer was valid.
        cases = (
            ("current", [*signed, "--require-manifest"], 0, current, None),
            (
                "older",
                ["--manifest", str(root / "older.manifest"), *key],
                0,
                older,
                "collector_attestation_manifest_rollback",
            ),
            (
                "unsigned",
                [
                    "--manifest",
                    str(root / "unsigned.manifest"),
                    "--manifest-sha256",
                    unsigned["manifest_sha256"],
                ],
                0,
                unsigned,
                missing,
            ),
            ("none", [], 0, attested_manifest(), missing),
            (
                "rejected",
                [*signed, "--manifest-min-sequence", "8", "--require-manifest"],
                EXIT_ACCESS_DENIED,
                attested_manifest(),
                missing,
            ),
        )
        target = start_target(arguments.pointer_bytes)
        try:
            for name, options, exit_code, identity, error_code in cases:
                directory = root / name
                directory.mkdir()
                log = directory / "events.jsonl"
                _, challenge = store.create_attestation_challenge(
                    {"collector_id": COLLECTOR_ID}
                )
                result = subprocess.run(
                    [
                        str(arguments.collector),
                        "--pid",
                        str(target.pid),
                        "--once",
                        "--quiet",
                        "--log",
                        str(log),
                        "--attestation-challenge",
                        challenge["challenge_id"],
                        "--attestation-nonce",
                        challenge["nonce"],
                        "--attestation-session",
                        challenge["session_id"],
                        "--require-attestation",
                        *options,
                    ],
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=60,
                )
                lines = log.read_bytes().splitlines()
                events = [json.loads(line) for line in lines]
                names = [event["event"] for event in events]
                answers = [
                    event["details"]
                    for event in events
                    if event["event"] == "collector_attestation_observed"
                ]
                context = f"{name}: exit {result.returncode}, events {names}"
                if result.returncode != exit_code:
                    raise RuntimeError(f"unexpected exit code; {context}")

                # One answer at startup and one after the scan. A run that ends
                # because the required manifest was rejected has the first only.
                attested = [
                    {field: answer.get(field) for field in identity}
                    for answer in answers
                ]
                if attested != [identity] * (2 if exit_code == 0 else 1):
                    raise RuntimeError(f"attested {attested}; {context}")

                # The complete log, with the answer repeated after the scan.
                code = deliver(store, directory, lines)
                if code != error_code:
                    raise RuntimeError(f"receiver answered {code}; {context}")
                state = store.session_status(challenge["session_id"])
                # deliver() sends the first record in a batch of its own.
                accepted = events[-1]["seq"] if error_code is None else 1
                if (
                    state["attestation_verified"] is not (error_code is None)
                    or state["last_event_seq"] != accepted
                ):
                    raise RuntimeError(f"unexpected session state {state}; {context}")
                print(f"{name}: attested {identity['manifest_format']}, receiver: {code}")
        finally:
            target.kill()
            target.communicate()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
