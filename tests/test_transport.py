#!/usr/bin/env python3
"""Protocol and persistence tests for issue #14 remote anchoring."""

from __future__ import annotations

import contextlib
import hashlib
import http.client
import io
import json
import os
import re
import select
import shutil
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import closing
from http import HTTPStatus
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from reference_receiver import (  # noqa: E402
    MAX_REQUEST_BYTES,
    AttestedManifest,
    ExpectedManifest,
    ReceiverError,
    ReceiverHttpServer,
    ReceiverStore,
    attestation_response,
)
from correlation_rules import CorrelationError  # noqa: E402
import telemetry_shipper  # noqa: E402
from telemetry_shipper import (  # noqa: E402
    ReceiverClient,
    RemoteRejectedError,
    SourceGapError,
    SpoolLimitError,
    TelemetryShipper,
    TransportSpool,
)
from transport_common import (  # noqa: E402
    PROTOCOL_VERSION,
    ProtocolError,
    chain_seed_from_open_record,
    verify_record,
)


def setUpModule() -> None:
    """Keep the test databases from waiting for the disk.

    Every store and spool call opens its own connection, so each write waits
    for several disk flushes. No test here depends on surviving a power loss.
    The receiver and the shipper themselves keep SQLite's default.
    """
    for owner in (ReceiverStore, TransportSpool):

        def connect(self: Any, original: Any = owner._connect) -> sqlite3.Connection:
            connection = original(self)
            connection.execute("PRAGMA synchronous = OFF")
            return connection

        patcher = mock.patch.object(owner, "_connect", connect)
        patcher.start()
        unittest.addModuleCleanup(patcher.stop)


def make_record(
    sequence: int,
    event: str,
    details: dict[str, Any],
    previous_chain: str,
) -> tuple[bytes, str]:
    body = (
        f'{{"seq":{sequence},"timestamp":"2026-07-31T00:00:00.000Z",'
        f'"severity":"info","event":"{event}","pid":0,"details":'
        + json.dumps(details, sort_keys=True, separators=(",", ":"))
    ).encode("utf-8")
    chain = hashlib.sha256(bytes.fromhex(previous_chain) + body).hexdigest()
    return body + f',"chain":"{chain}"}}'.encode("ascii"), chain


def make_session_records(
    count: int = 4, seed_byte: int = 0x42, schema_version: int = 4
) -> tuple[str, list[bytes]]:
    seed = bytes([seed_byte]) * 32
    seed_hex = seed.hex()
    records: list[bytes] = []
    chain = seed_hex
    first, chain = make_record(
        1,
        "log_segment_opened",
        {"schema": schema_version, "chain_seed": seed_hex},
        chain,
    )
    records.append(first)
    for sequence in range(2, count + 1):
        record, chain = make_record(
            sequence, "scan_completed", {"scan_id": sequence - 1}, chain
        )
        records.append(record)
    return seed_hex, records


def session_request(
    seed: str,
    client_session_id: str = "a" * 32,
    schema_version: int = 4,
    requested_session_id: str | None = None,
) -> dict[str, Any]:
    request = {
        "protocol_version": PROTOCOL_VERSION,
        "client_session_id": client_session_id,
        "collector_id": "test-endpoint",
        "schema_version": schema_version,
        "chain_algorithm": "sha256",
        "chain_seed": seed,
    }
    if requested_session_id is not None:
        request["requested_session_id"] = requested_session_id
    return request


def batch_request(
    seed: str, records: list[bytes], batch_sequence: int = 1
) -> dict[str, Any]:
    return {
        "batch_seq": batch_sequence,
        "first_event_seq": int(json.loads(records[0])["seq"]),
        "last_event_seq": int(json.loads(records[-1])["seq"]),
        "previous_chain": seed,
        "chain_head": str(json.loads(records[-1])["chain"]),
        "records": [record.decode("utf-8") for record in records],
    }


def attested_manifest(
    manifest_format: str = "none",
    sequence: int | None = None,
    build_id: str | None = None,
    sha256: str | None = None,
) -> dict[str, Any]:
    return {
        "manifest_format": manifest_format,
        "manifest_sequence": sequence,
        "manifest_build_id": build_id,
        "manifest_sha256": sha256,
    }


def make_attestation_records(
    seed: str,
    challenge: dict[str, Any],
    file_digest: str,
    mapped_digest: str,
    response_override: str | None = None,
    session_override: str | None = None,
    manifest: dict[str, Any] | None = None,
    response_version: int = 3,
    details_override: dict[str, Any] | None = None,
) -> list[bytes]:
    first, chain = make_record(
        1,
        "log_segment_opened",
        {"agent": "anticheat-collector", "schema": 5, "chain_seed": seed},
        seed,
    )
    nonce_digest = hashlib.sha256(bytes.fromhex(challenge["nonce"])).hexdigest()
    session_id = session_override or challenge["session_id"]
    collector_version = "0.4.0"
    collector_build_id = file_digest
    # Written out here rather than imported, so that a mistake in the
    # receiver's encoding cannot hide behind the same mistake in the tests.
    manifest_fields: dict[str, Any] = {}
    manifest_bytes = b""
    if response_version == 3:
        manifest = manifest or attested_manifest()
        manifest_fields = {"response_version": 3, **manifest}
        formats = ("none", "ac-manifest-v1", "ac-manifest-v2")
        manifest_bytes = (
            bytes([formats.index(manifest["manifest_format"])])
            + (manifest["manifest_sequence"] or 0).to_bytes(8, "big")
            + bytes.fromhex(manifest["manifest_build_id"] or "00" * 32)
            + bytes.fromhex(manifest["manifest_sha256"] or "00" * 32)
        )
    response = hashlib.sha256(
        f"ac-collector-attestation-v{response_version}".encode("ascii")
        + bytes.fromhex(challenge["challenge_id"])
        + bytes.fromhex(challenge["nonce"])
        + bytes.fromhex(session_id)
        + bytes([len(collector_version.encode("utf-8"))])
        + collector_version.encode("utf-8")
        + bytes.fromhex(collector_build_id)
        + bytes.fromhex(file_digest)
        + bytes.fromhex(mapped_digest)
        + manifest_bytes
    ).hexdigest()
    attestation, _ = make_record(
        2,
        "collector_attestation_observed",
        {
            "challenge_id": challenge["challenge_id"],
            "nonce_sha256": nonce_digest,
            "file_sha256": file_digest,
            "expected_mapped_sha256": mapped_digest,
            "observed_mapped_sha256": mapped_digest,
            "response_sha256": response_override or response,
            "server_session_id": session_id,
            "collector_version": collector_version,
            "collector_build_id": collector_build_id,
            "mapped_matches_disk": True,
            "complete": True,
            **manifest_fields,
            **(details_override or {}),
        },
        chain,
    )
    return [first, attestation]


def make_next_scan(
    records: list[bytes], answer: dict[str, Any] | None = None
) -> list[bytes]:
    """What the collector logs next: a scan, and its answer once more."""
    last = json.loads(records[-1])
    scan, chain = make_record(
        last["seq"] + 1, "scan_completed", {"scan_id": 1}, last["chain"]
    )
    repeated, _ = make_record(
        last["seq"] + 2,
        "collector_attestation_observed",
        (answer or last["details"]) | {"scan_id": 1},
        chain,
    )
    return [scan, repeated]


class DirectStoreClient:
    def __init__(self, store: ReceiverStore):
        self.store = store

    def request(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        if path == "/v1/sessions":
            _, response = self.store.create_session(payload)
            return response
        session_id = path.split("/")[3]
        if path.endswith("/batches"):
            _, response = self.store.append_batch(session_id, payload)
            return response
        if path.endswith("/heartbeat"):
            _, response = self.store.append_heartbeat(session_id, payload)
            return response
        raise AssertionError(f"unexpected path {path}")


class RecordVerificationTests(unittest.TestCase):
    def test_open_record_exposes_seed_and_verifies(self) -> None:
        seed, records = make_session_records(1)
        self.assertEqual(chain_seed_from_open_record(records[0], 4), seed)
        verified = verify_record(records[0], seed, 1)
        self.assertEqual(verified.sequence, 1)
        self.assertEqual(verified.event, "log_segment_opened")

    def test_modified_record_is_rejected(self) -> None:
        seed, records = make_session_records(1)
        modified = records[0].replace(b'"schema":4', b'"schema":5')
        with self.assertRaisesRegex(ProtocolError, "chain mismatch"):
            verify_record(modified, seed, 1)

    def test_missing_event_sequence_is_rejected(self) -> None:
        seed, records = make_session_records(2)
        first = verify_record(records[0], seed, 1)
        with self.assertRaisesRegex(ProtocolError, "sequence mismatch"):
            verify_record(records[1], first.chain, 3)


class ReceiverStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.store = ReceiverStore(Path(self.temporary.name) / "receiver.sqlite3")
        self.seed, self.records = make_session_records(4)
        status, response = self.store.create_session(session_request(self.seed))
        self.assertEqual(status, HTTPStatus.CREATED)
        self.session_id = response["session_id"]

    def test_session_registration_is_idempotent(self) -> None:
        status, response = self.store.create_session(session_request(self.seed))
        self.assertEqual(status, HTTPStatus.OK)
        self.assertTrue(response["duplicate"])
        self.assertEqual(response["session_id"], self.session_id)

    def test_schema_five_session_is_accepted(self) -> None:
        seed, records = make_session_records(
            1,
            seed_byte=0x51,
            schema_version=5,
        )
        request = session_request(
            seed,
            client_session_id="5" * 32,
            schema_version=5,
        )
        status, _response = self.store.create_session(request)
        self.assertEqual(status, HTTPStatus.CREATED)
        self.assertEqual(chain_seed_from_open_record(records[0], 5), seed)

    def test_session_idempotency_key_cannot_change_metadata(self) -> None:
        request = session_request(self.seed)
        request["collector_id"] = "different-endpoint"
        with self.assertRaises(ReceiverError) as captured:
            self.store.create_session(request)
        self.assertEqual(captured.exception.status, HTTPStatus.CONFLICT)

    def test_batch_is_verified_and_duplicate_is_idempotent(self) -> None:
        request = batch_request(self.seed, self.records)
        status, response = self.store.append_batch(self.session_id, request)
        self.assertEqual(status, HTTPStatus.ACCEPTED)
        self.assertFalse(response["duplicate"])

        status, response = self.store.append_batch(self.session_id, request)
        self.assertEqual(status, HTTPStatus.OK)
        self.assertTrue(response["duplicate"])
        self.assertEqual(response["chain_head"], request["chain_head"])

    def test_duplicate_batch_with_changed_content_is_rejected(self) -> None:
        request = batch_request(self.seed, self.records)
        self.store.append_batch(self.session_id, request)
        changed = dict(request)
        changed["records"] = list(request["records"])
        changed["records"][-1] = changed["records"][-1].replace("scan_id", "scan_ix")
        with self.assertRaises(ReceiverError) as captured:
            self.store.append_batch(self.session_id, changed)
        self.assertEqual(captured.exception.code, "batch_idempotency_conflict")

    def test_reordered_batch_is_rejected(self) -> None:
        request = batch_request(self.seed, self.records, batch_sequence=2)
        with self.assertRaises(ReceiverError) as captured:
            self.store.append_batch(self.session_id, request)
        self.assertEqual(captured.exception.code, "batch_sequence_gap")

    def test_tampered_record_is_rejected(self) -> None:
        request = batch_request(self.seed, self.records)
        request["records"] = list(request["records"])
        request["records"][1] = request["records"][1].replace("scan_id", "scan_ix")
        with self.assertRaises(ReceiverError) as captured:
            self.store.append_batch(self.session_id, request)
        self.assertEqual(captured.exception.code, "event_chain_invalid")

    def test_wrong_previous_anchor_is_rejected(self) -> None:
        request = batch_request(self.seed, self.records)
        request["previous_chain"] = (b"wrong anchor".ljust(32, b"!")).hex()
        with self.assertRaises(ReceiverError) as captured:
            self.store.append_batch(self.session_id, request)
        self.assertEqual(captured.exception.code, "anchor_mismatch")

    def test_heartbeat_anchors_current_remote_head(self) -> None:
        request = batch_request(self.seed, self.records)
        self.store.append_batch(self.session_id, request)
        heartbeat = {
            "heartbeat_seq": 1,
            "last_batch_seq": 1,
            "last_event_seq": 4,
            "chain_head": request["chain_head"],
        }
        status, response = self.store.append_heartbeat(self.session_id, heartbeat)
        self.assertEqual(status, HTTPStatus.ACCEPTED)
        self.assertFalse(response["duplicate"])
        status, response = self.store.append_heartbeat(self.session_id, heartbeat)
        self.assertEqual(status, HTTPStatus.OK)
        self.assertTrue(response["duplicate"])

    def test_heartbeat_with_stale_anchor_is_rejected(self) -> None:
        request = batch_request(self.seed, self.records)
        self.store.append_batch(self.session_id, request)
        heartbeat = {
            "heartbeat_seq": 1,
            "last_batch_seq": 0,
            "last_event_seq": 0,
            "chain_head": self.seed,
        }
        with self.assertRaises(ReceiverError) as captured:
            self.store.append_heartbeat(self.session_id, heartbeat)
        self.assertEqual(captured.exception.code, "heartbeat_anchor_mismatch")

    def test_stale_heartbeat_marks_session_terminal(self) -> None:
        state = self.store.session_status(self.session_id)
        expired = self.store.expire_sessions(
            int(state["heartbeat_deadline_ms"]) + 1
        )
        self.assertEqual(expired, 1)
        terminal = self.store.session_status(self.session_id)
        self.assertEqual(terminal["state"], "heartbeat_timeout")
        self.assertIsNotNone(terminal["terminal_at_ms"])
        with self.assertRaises(ReceiverError) as captured:
            self.store.append_heartbeat(
                self.session_id,
                {
                    "heartbeat_seq": 1,
                    "last_batch_seq": 0,
                    "last_event_seq": 0,
                    "chain_head": self.seed,
                },
            )
        self.assertEqual(captured.exception.code, "session_terminal")

    def test_explicit_terminal_transition_is_idempotent_and_final(self) -> None:
        request = {
            "state": "collector_loss",
            "reason": "collector exited without a chained stop event",
            "restart_count": 2,
            "processes": {
                "collector": {
                    "pid": 4321,
                    "creation_time_ms": 123456,
                    "observed_sha256": "d" * 64,
                }
            },
        }
        status, response = self.store.mark_session_terminal(
            self.session_id, request
        )
        self.assertEqual(status, HTTPStatus.ACCEPTED)
        self.assertFalse(response["duplicate"])
        status, response = self.store.mark_session_terminal(
            self.session_id, request
        )
        self.assertEqual(status, HTTPStatus.OK)
        self.assertTrue(response["duplicate"])
        state = self.store.session_status(self.session_id)
        self.assertEqual(state["state"], "collector_loss")
        self.assertEqual(state["restart_count"], 2)
        self.assertEqual(
            state["terminal_details"]["processes"]["collector"]["pid"],
            4321,
        )
        with self.assertRaises(ReceiverError) as captured:
            self.store.mark_session_terminal(
                self.session_id,
                {
                    "state": "clean_shutdown",
                    "reason": "conflicting terminal claim",
                },
            )
        self.assertEqual(captured.exception.code, "terminal_transition_conflict")

    def test_heartbeat_renews_authoritative_deadline(self) -> None:
        initial = self.store.session_status(self.session_id)
        request = batch_request(self.seed, self.records)
        self.store.append_batch(self.session_id, request)
        heartbeat_time = int(initial["heartbeat_deadline_ms"]) - 1
        with mock.patch("reference_receiver._now_ms", return_value=heartbeat_time):
            self.store.append_heartbeat(
                self.session_id,
                {
                    "heartbeat_seq": 1,
                    "last_batch_seq": 1,
                    "last_event_seq": 4,
                    "chain_head": request["chain_head"],
                },
            )
            renewed = self.store.session_status(self.session_id)
        self.assertGreater(
            int(renewed["heartbeat_deadline_ms"]),
            int(initial["heartbeat_deadline_ms"]),
        )


class CollectorAttestationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.file_digest = "1" * 64
        self.mapped_digest = "2" * 64
        self.store = ReceiverStore(
            Path(self.temporary.name) / "receiver.sqlite3",
            trusted_collectors={
                "test-endpoint": (self.file_digest, self.mapped_digest)
            },
            attestation_ttl_ms=60_000,
        )

    def _challenge_and_session(self) -> tuple[dict[str, Any], str, str]:
        status, challenge = self.store.create_attestation_challenge(
            {"collector_id": "test-endpoint"}
        )
        self.assertEqual(status, HTTPStatus.CREATED)
        seed = "3" * 64
        status, session = self.store.create_session(
            session_request(
                seed,
                schema_version=5,
                requested_session_id=challenge["session_id"],
            )
        )
        self.assertEqual(status, HTTPStatus.CREATED)
        return challenge, session["session_id"], seed

    def test_trusted_collector_challenge_is_issued(self) -> None:
        status, challenge = self.store.create_attestation_challenge(
            {"collector_id": "test-endpoint"}
        )
        self.assertEqual(status, HTTPStatus.CREATED)
        self.assertEqual(len(challenge["challenge_id"]), 32)
        self.assertEqual(len(challenge["nonce"]), 64)
        self.assertEqual(len(challenge["session_id"]), 32)

    def test_reservation_cannot_be_claimed_twice_before_attestation(self) -> None:
        challenge, session_id, _ = self._challenge_and_session()
        with self.assertRaises(ReceiverError) as captured:
            self.store.create_session(
                session_request(
                    "4" * 64,
                    client_session_id="b" * 32,
                    schema_version=5,
                    requested_session_id=challenge["session_id"],
                )
            )
        self.assertEqual(captured.exception.status, HTTPStatus.CONFLICT)
        self.assertEqual(captured.exception.code, "session_reservation_invalid")
        self.assertEqual(self.store.session_status(session_id)["state"], "awaiting_attestation")

    def test_unregistered_collector_cannot_request_challenge(self) -> None:
        with self.assertRaises(ReceiverError) as captured:
            self.store.create_attestation_challenge({"collector_id": "unknown"})
        self.assertEqual(captured.exception.code, "collector_not_trusted")

    def test_valid_attestation_is_anchored_to_session(self) -> None:
        challenge, session_id, seed = self._challenge_and_session()
        records = make_attestation_records(
            seed, challenge, self.file_digest, self.mapped_digest
        )
        status, _ = self.store.append_batch(
            session_id, batch_request(seed, records)
        )
        self.assertEqual(status, HTTPStatus.ACCEPTED)
        state = self.store.session_status(session_id)
        self.assertTrue(state["attestation_required"])
        self.assertTrue(state["attestation_verified"])
        self.assertEqual(
            state["attestation_challenge_id"], challenge["challenge_id"]
        )

    def test_invalid_nonce_response_is_rejected(self) -> None:
        challenge, session_id, seed = self._challenge_and_session()
        records = make_attestation_records(
            seed,
            challenge,
            self.file_digest,
            self.mapped_digest,
            response_override="f" * 64,
        )
        with self.assertRaises(ReceiverError) as captured:
            self.store.append_batch(session_id, batch_request(seed, records))
        self.assertEqual(captured.exception.code, "collector_attestation_invalid")

    def test_heartbeat_requires_verified_attestation(self) -> None:
        _challenge, session_id, seed = self._challenge_and_session()
        with self.assertRaises(ReceiverError) as captured:
            self.store.append_heartbeat(
                session_id,
                {
                    "heartbeat_seq": 1,
                    "last_batch_seq": 0,
                    "last_event_seq": 0,
                    "chain_head": seed,
                },
            )
        self.assertEqual(captured.exception.code, "collector_attestation_required")

    def test_challenge_cannot_be_replayed_across_sessions(self) -> None:
        challenge, first_session, first_seed = self._challenge_and_session()
        first_records = make_attestation_records(
            first_seed, challenge, self.file_digest, self.mapped_digest
        )
        self.store.append_batch(
            first_session, batch_request(first_seed, first_records)
        )

        _, second_challenge = self.store.create_attestation_challenge(
            {"collector_id": "test-endpoint"}
        )
        second_seed = "4" * 64
        _, second = self.store.create_session(
            session_request(
                second_seed,
                client_session_id="b" * 32,
                schema_version=5,
                requested_session_id=second_challenge["session_id"],
            )
        )
        second_records = make_attestation_records(
            second_seed,
            challenge,
            self.file_digest,
            self.mapped_digest,
            session_override=second["session_id"],
        )
        with self.assertRaises(ReceiverError) as captured:
            self.store.append_batch(
                second["session_id"], batch_request(second_seed, second_records)
            )
        self.assertEqual(
            captured.exception.code, "collector_attestation_wrong_session"
        )

    def _attestation_state(self, session_id: str) -> dict[str, Any]:
        with closing(sqlite3.connect(self.store.database)) as connection:
            connection.row_factory = sqlite3.Row
            return dict(
                connection.execute(
                    """
                    SELECT consumed_session_id, validated_at_ms, state,
                           attestation_verified, attestation_challenge_id,
                           attested_manifest_json, heartbeat_deadline_ms
                      FROM sessions
                      JOIN attestation_challenges
                        ON challenge_id = attestation_challenge_id
                     WHERE session_id = ?
                    """,
                    (session_id,),
                ).fetchone()
            )

    def test_repeated_answer_is_accepted_and_changes_nothing(self) -> None:
        challenge, session_id, seed = self._challenge_and_session()
        records = make_attestation_records(
            seed, challenge, self.file_digest, self.mapped_digest
        )
        self.store.append_batch(session_id, batch_request(seed, records))
        before = self._attestation_state(session_id)
        self.assertEqual(before["consumed_session_id"], session_id)

        # Scans go on long after the challenge has expired.
        chain = json.loads(records[-1])["chain"]
        with mock.patch(
            "reference_receiver._now_ms",
            return_value=int(challenge["expires_at_ms"]) + 1,
        ):
            status, response = self.store.append_batch(
                session_id, batch_request(chain, make_next_scan(records), 2)
            )
        self.assertEqual(status, HTTPStatus.ACCEPTED)
        self.assertEqual(response["next_event_seq"], 5)
        self.assertEqual(self._attestation_state(session_id), before)

    def test_repeated_answer_in_the_first_batch_is_accepted(self) -> None:
        challenge, session_id, seed = self._challenge_and_session()
        records = make_attestation_records(
            seed, challenge, self.file_digest, self.mapped_digest
        )
        records += make_next_scan(records)
        records += make_next_scan(records)
        self.store.append_batch(session_id, batch_request(seed, records))
        state = self.store.session_status(session_id)
        self.assertTrue(state["attestation_verified"])
        self.assertEqual(state["last_event_seq"], 6)

    def test_repeated_answer_is_verified_in_full(self) -> None:
        challenge, session_id, seed = self._challenge_and_session()
        records = make_attestation_records(
            seed, challenge, self.file_digest, self.mapped_digest
        )
        self.store.append_batch(session_id, batch_request(seed, records))
        chain = json.loads(records[-1])["chain"]
        answer = json.loads(records[-1])["details"]
        # A correct response for an image that is not the registered one.
        modified = json.loads(
            make_attestation_records(
                seed, challenge, self.file_digest, "9" + self.mapped_digest[1:]
            )[-1]
        )["details"]
        invalid = "collector_attestation_invalid"
        for name, code, later in (
            ("digest does not match", invalid, answer | {"response_sha256": "f" * 64}),
            ("nonce does not match", invalid, answer | {"nonce_sha256": "f" * 64}),
            ("image was modified", invalid, answer | {"mapped_matches_disk": False}),
            ("measurement incomplete", invalid, answer | {"complete": False}),
            ("image is not the registered one", invalid, modified),
            (
                "names another session",
                "collector_attestation_wrong_session",
                answer | {"server_session_id": "0" * 32},
            ),
        ):
            with self.subTest(name):
                # A valid repeat earlier in the batch must not hide it.
                scans = make_next_scan(records)
                scans += make_next_scan(scans, later)
                with self.assertRaises(ReceiverError) as captured:
                    self.store.append_batch(
                        session_id, batch_request(chain, scans, 2)
                    )
                self.assertEqual(captured.exception.code, code)
                self.assertEqual(
                    self.store.session_status(session_id)["last_event_seq"], 2
                )

    def test_consumed_challenge_cannot_be_used_by_another_collector(self) -> None:
        identity = (self.file_digest, self.mapped_digest)
        self.store = ReceiverStore(
            self.store.database,
            trusted_collectors={"test-endpoint": identity, "other": identity},
        )
        challenge, session_id, seed = self._challenge_and_session()
        records = make_attestation_records(
            seed, challenge, self.file_digest, self.mapped_digest
        )
        self.store.append_batch(session_id, batch_request(seed, records))

        _, other = self.store.create_attestation_challenge({"collector_id": "other"})
        self.store.create_session(
            session_request(
                seed,
                client_session_id="b" * 32,
                schema_version=5,
                requested_session_id=other["session_id"],
            )
            | {"collector_id": "other"}
        )
        with self.assertRaises(ReceiverError) as captured:
            self.store.append_batch(other["session_id"], batch_request(seed, records))
        self.assertEqual(captured.exception.code, "collector_attestation_invalid")

    def test_expired_challenge_is_rejected(self) -> None:
        challenge, session_id, seed = self._challenge_and_session()
        records = make_attestation_records(
            seed, challenge, self.file_digest, self.mapped_digest
        )
        with mock.patch(
            "reference_receiver._now_ms",
            return_value=int(challenge["expires_at_ms"]) + 1,
        ):
            with self.assertRaises(ReceiverError) as captured:
                self.store.append_batch(session_id, batch_request(seed, records))
        self.assertEqual(captured.exception.code, "collector_attestation_expired")

    def test_challenge_survives_receiver_restart(self) -> None:
        challenge, session_id, seed = self._challenge_and_session()
        restarted = ReceiverStore(
            self.store.database,
            trusted_collectors={
                "test-endpoint": (self.file_digest, self.mapped_digest)
            },
            attestation_ttl_ms=60_000,
        )
        records = make_attestation_records(
            seed, challenge, self.file_digest, self.mapped_digest
        )
        status, _ = restarted.append_batch(
            session_id, batch_request(seed, records)
        )
        self.assertEqual(status, HTTPStatus.ACCEPTED)
        self.assertTrue(restarted.session_status(session_id)["attestation_verified"])

    def test_modified_mapped_identity_is_rejected(self) -> None:
        challenge, session_id, seed = self._challenge_and_session()
        modified = "9" + self.mapped_digest[1:]
        records = make_attestation_records(
            seed, challenge, self.file_digest, modified
        )
        with self.assertRaises(ReceiverError) as captured:
            self.store.append_batch(session_id, batch_request(seed, records))
        self.assertEqual(captured.exception.code, "collector_attestation_invalid")

    def test_shipper_registers_the_challenge_reserved_session(self) -> None:
        status, challenge = self.store.create_attestation_challenge(
            {"collector_id": "test-endpoint"}
        )
        self.assertEqual(status, HTTPStatus.CREATED)
        seed = "8" * 64
        records = make_attestation_records(
            seed, challenge, self.file_digest, self.mapped_digest
        )
        log = Path(self.temporary.name) / "attested-events.jsonl"
        log.write_bytes(b"\n".join(records) + b"\n")
        spool = TransportSpool(
            Path(self.temporary.name) / "attested-spool.sqlite3",
            log,
            "test-endpoint",
        )
        result = spool.ingest_available()
        self.assertEqual(result.records, 2)
        shipper = TelemetryShipper(spool, DirectStoreClient(self.store))
        registered, delivered, heartbeat = shipper.flush(heartbeat=True)
        self.assertEqual((registered, delivered, heartbeat), (1, 1, True))
        state = self.store.session_status(challenge["session_id"])
        self.assertTrue(state["attestation_verified"])

        # The shipper goes on after the scans, which repeat the answer.
        for _ in range(2):
            scan = make_next_scan(records)
            records += scan
            with log.open("ab") as file:
                file.write(b"\n".join(scan) + b"\n")
            spool.ingest_available()
            self.assertEqual(shipper.flush(heartbeat=True), (0, 1, True))
        state = self.store.session_status(challenge["session_id"])
        self.assertTrue(state["attestation_verified"])
        self.assertEqual(state["last_event_seq"], 6)


class AttestedManifestTests(unittest.TestCase):
    """The collector must attest signed manifest 7, or newer, for one build."""

    BUILD_ID = "ab" * 32
    MANIFEST_SHA256 = "11" * 32
    CURRENT = attested_manifest("ac-manifest-v2", 7, BUILD_ID, MANIFEST_SHA256)

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.file_digest = "1" * 64
        self.mapped_digest = "2" * 64
        self.clients = 0
        self.store = self.open_store(ExpectedManifest(7, self.BUILD_ID))

    def open_store(self, expected: ExpectedManifest | None) -> ReceiverStore:
        return ReceiverStore(
            Path(self.temporary.name) / "receiver.sqlite3",
            trusted_collectors={
                "test-endpoint": (self.file_digest, self.mapped_digest)
            },
            expected_manifests=(
                {} if expected is None else {"test-endpoint": expected}
            ),
        )

    def open_session(self) -> tuple[dict[str, Any], str]:
        """Reserve a session and register it; returns its challenge and seed."""
        self.clients += 1
        seed = f"{self.clients:02x}" * 32
        _, challenge = self.store.create_attestation_challenge(
            {"collector_id": "test-endpoint"}
        )
        self.store.create_session(
            session_request(
                seed,
                client_session_id=f"{self.clients:032x}",
                schema_version=5,
                requested_session_id=challenge["session_id"],
            )
        )
        return challenge, seed

    def attest(self, **arguments: Any) -> dict[str, Any]:
        """Deliver one attestation and return the session status."""
        challenge, seed = self.open_session()
        records = make_attestation_records(
            seed, challenge, self.file_digest, self.mapped_digest, **arguments
        )
        self.store.append_batch(challenge["session_id"], batch_request(seed, records))
        return self.store.session_status(challenge["session_id"])

    def assert_rejected(self, code: str, **arguments: Any) -> None:
        with self.assertRaises(ReceiverError) as captured:
            self.attest(**arguments)
        self.assertEqual(captured.exception.code, code)

    def test_expected_manifest_is_verified_and_reported(self) -> None:
        state = self.attest(manifest=self.CURRENT)
        self.assertTrue(state["attestation_verified"])
        self.assertEqual(
            state["attested_manifest"],
            {
                "format": "ac-manifest-v2",
                "sequence": 7,
                "build_id": self.BUILD_ID,
                "sha256": self.MANIFEST_SHA256,
            },
        )

    def test_newer_sequence_of_the_expected_build_is_accepted(self) -> None:
        state = self.attest(manifest=self.CURRENT | {"manifest_sequence": 8})
        self.assertEqual(state["attested_manifest"]["sequence"], 8)

    def test_wrong_build_id_is_rejected(self) -> None:
        for sequence in (7, 8):
            with self.subTest(sequence=sequence):
                self.assert_rejected(
                    "collector_attestation_manifest_mismatch",
                    manifest=self.CURRENT
                    | {"manifest_sequence": sequence, "manifest_build_id": "cd" * 32},
                )

    def test_older_sequence_is_rejected(self) -> None:
        for build_id in (self.BUILD_ID, "cd" * 32):
            with self.subTest(build_id=build_id):
                self.assert_rejected(
                    "collector_attestation_manifest_rollback",
                    manifest=self.CURRENT
                    | {"manifest_sequence": 6, "manifest_build_id": build_id},
                )

    def test_missing_manifest_is_rejected(self) -> None:
        self.assert_rejected("collector_attestation_manifest_missing")

    def test_unsigned_manifest_does_not_replace_the_signed_one(self) -> None:
        self.assert_rejected(
            "collector_attestation_manifest_missing",
            manifest=attested_manifest("ac-manifest-v1", sha256=self.MANIFEST_SHA256),
        )

    def test_v2_response_is_rejected_as_a_downgrade(self) -> None:
        self.assert_rejected("collector_attestation_downgraded", response_version=2)

    def test_v3_response_cannot_be_relabelled_as_v2(self) -> None:
        self.store = self.open_store(None)
        self.assert_rejected(
            "collector_attestation_invalid",
            manifest=self.CURRENT,
            details_override={"response_version": 2, **dict.fromkeys(self.CURRENT)},
        )

    def test_v2_response_cannot_name_a_manifest(self) -> None:
        # The digest is right, but a version 2 digest covers none of these.
        self.store = self.open_store(None)
        for field, value in (
            *self.CURRENT.items(),
            ("manifest_format", "none"),
            ("manifest_key_id", "00" * 8),
        ):
            with self.subTest(field=field, value=value):
                self.assert_rejected(
                    "collector_attestation_invalid",
                    response_version=2,
                    details_override={field: value},
                )
        state = self.attest(
            response_version=2, details_override=dict.fromkeys(self.CURRENT)
        )
        self.assertTrue(state["attestation_verified"])
        self.assertIsNone(state["attested_manifest"])

    def test_exact_manifest_file_can_be_pinned(self) -> None:
        self.store = self.open_store(
            ExpectedManifest(7, self.BUILD_ID, self.MANIFEST_SHA256)
        )
        self.assertTrue(self.attest(manifest=self.CURRENT)["attestation_verified"])
        self.assert_rejected(
            "collector_attestation_manifest_mismatch",
            manifest=self.CURRENT | {"manifest_sha256": "22" * 32},
        )

    def test_altered_response_digest_is_rejected(self) -> None:
        self.assert_rejected(
            "collector_attestation_invalid",
            manifest=self.CURRENT,
            response_override="f" * 64,
        )

    def test_every_manifest_field_is_covered_by_the_response(self) -> None:
        # The collector answered for one manifest; the event names another.
        self.store = self.open_store(None)
        for field, value in (
            ("manifest_sequence", 9),
            ("manifest_build_id", "cd" * 32),
            ("manifest_sha256", "22" * 32),
        ):
            with self.subTest(field=field):
                self.assert_rejected(
                    "collector_attestation_invalid",
                    manifest=self.CURRENT,
                    details_override={field: value},
                )
        self.assert_rejected(
            "collector_attestation_invalid", details_override=self.CURRENT
        )
        self.assert_rejected(
            "collector_attestation_invalid",
            manifest=self.CURRENT,
            details_override=attested_manifest(),
        )

    def test_malformed_manifest_identity_is_rejected(self) -> None:
        self.store = self.open_store(None)
        for override in (
            {"response_version": 4},
            {"response_version": 1},
            {"response_version": None},
            {"manifest_format": "ac-manifest-v3"},
            {"manifest_format": None},
            {"manifest_format": []},
            {"manifest_sequence": 0},
            {"manifest_sequence": True},
            {"manifest_sequence": 1 << 64},
            {"manifest_build_id": "AB" * 32},
            {"manifest_sha256": None},
        ):
            with self.subTest(override=override):
                self.assert_rejected(
                    "collector_attestation_invalid",
                    manifest=self.CURRENT,
                    details_override=override,
                )
        # An unknown version is not a version 2 response, even with its digest.
        for version in (1, 4):
            with self.subTest(version=version):
                self.assert_rejected(
                    "collector_attestation_invalid",
                    response_version=2,
                    details_override={"response_version": version},
                )
        # A value the format does not define would not be covered by the digest.
        for manifest, override in (
            (attested_manifest(), {"manifest_sequence": 7}),
            (attested_manifest(), {"manifest_sha256": "11" * 32}),
            (
                attested_manifest("ac-manifest-v1", sha256="11" * 32),
                {"manifest_build_id": self.BUILD_ID},
            ),
        ):
            with self.subTest(uncovered=override):
                self.assert_rejected(
                    "collector_attestation_invalid",
                    manifest=manifest,
                    details_override=override,
                )

    def repeat_answer(
        self, first: dict[str, Any], later: dict[str, Any], one_batch: bool
    ) -> dict[str, Any]:
        """Attest twice in one session and return its status."""
        challenge, seed = self.open_session()
        records, others = (
            make_attestation_records(
                seed, challenge, self.file_digest, self.mapped_digest, **arguments
            )
            for arguments in (first, later)
        )
        scan = make_next_scan(records, json.loads(others[-1])["details"])
        session_id = challenge["session_id"]
        if one_batch:
            self.store.append_batch(session_id, batch_request(seed, records + scan))
        else:
            self.store.append_batch(session_id, batch_request(seed, records))
            chain = json.loads(records[-1])["chain"]
            self.store.append_batch(session_id, batch_request(chain, scan, 2))
        return self.store.session_status(session_id)

    def test_repeated_answer_must_name_the_same_manifest(self) -> None:
        current = {"manifest": self.CURRENT}
        newer = {"manifest": self.CURRENT | {"manifest_sequence": 8}}
        version_2 = {"response_version": 2}
        # Each of these answers is acceptable as the first one of a session.
        for expected, first, later in (
            (ExpectedManifest(7, self.BUILD_ID), current, newer),
            (None, current, newer),
            (None, current, {}),
            (None, {}, current),
            (None, current, version_2),
            (None, version_2, current),
        ):
            self.store = self.open_store(expected)
            for one_batch in (False, True):
                with self.subTest(first=first, later=later, one_batch=one_batch):
                    state = self.repeat_answer(first, first, one_batch)
                    self.assertTrue(state["attestation_verified"])
                    self.assertEqual(state["last_event_seq"], 4)
                    with self.assertRaises(ReceiverError) as captured:
                        self.repeat_answer(first, later, one_batch)
                    self.assertEqual(
                        captured.exception.code, "manifest_identity_conflict"
                    )

    def test_repeated_answer_is_checked_against_the_current_policy(self) -> None:
        challenge, seed = self.open_session()
        records = make_attestation_records(
            seed,
            challenge,
            self.file_digest,
            self.mapped_digest,
            manifest=self.CURRENT,
        )
        session_id = challenge["session_id"]
        self.store.append_batch(session_id, batch_request(seed, records))
        # The receiver restarts and now expects a newer manifest.
        self.store = self.open_store(ExpectedManifest(8, self.BUILD_ID))
        chain = json.loads(records[-1])["chain"]
        with self.assertRaises(ReceiverError) as captured:
            self.store.append_batch(
                session_id, batch_request(chain, make_next_scan(records), 2)
            )
        self.assertEqual(
            captured.exception.code, "collector_attestation_manifest_rollback"
        )

    def test_response_cannot_be_replayed_into_another_session(self) -> None:
        first, first_seed = self.open_session()
        second, second_seed = self.open_session()
        answer = json.loads(
            make_attestation_records(
                first_seed,
                first,
                self.file_digest,
                self.mapped_digest,
                manifest=self.CURRENT,
            )[-1]
        )["details"]
        for code, override in (
            ("collector_attestation_wrong_session", {}),
            (
                "collector_attestation_wrong_session",
                {"server_session_id": second["session_id"]},
            ),
            (
                "collector_attestation_invalid",
                {
                    "server_session_id": second["session_id"],
                    "challenge_id": second["challenge_id"],
                    "nonce_sha256": hashlib.sha256(
                        bytes.fromhex(second["nonce"])
                    ).hexdigest(),
                },
            ),
        ):
            with self.subTest(override=sorted(override)):
                records = make_attestation_records(
                    second_seed,
                    second,
                    self.file_digest,
                    self.mapped_digest,
                    details_override=answer | override,
                )
                with self.assertRaises(ReceiverError) as captured:
                    self.store.append_batch(
                        second["session_id"], batch_request(second_seed, records)
                    )
                self.assertEqual(captured.exception.code, code)

    def test_without_an_expected_manifest_any_identity_is_accepted(self) -> None:
        self.store = self.open_store(None)
        for manifest in (
            attested_manifest(),
            attested_manifest("ac-manifest-v1", sha256="11" * 32),
            self.CURRENT | {"manifest_sequence": 1},
        ):
            with self.subTest(manifest=manifest["manifest_format"]):
                state = self.attest(manifest=manifest)
                self.assertTrue(state["attestation_verified"])
                self.assertEqual(
                    state["attested_manifest"]["format"], manifest["manifest_format"]
                )
        # Released collectors up to 0.6.0 answer with version 2.
        state = self.attest(response_version=2)
        self.assertTrue(state["attestation_verified"])
        self.assertIsNone(state["attested_manifest"])

    def test_session_cannot_report_one_manifest_and_attest_another(self) -> None:
        self.store = self.open_store(None)
        for attested, accepted in (
            (self.CURRENT, True),
            (self.CURRENT | {"manifest_sequence": 8}, False),
            (self.CURRENT | {"manifest_build_id": "cd" * 32}, False),
            (attested_manifest(), False),
        ):
            for order in ("report first", "attestation first", "one batch"):
                with self.subTest(attested=attested, order=order):
                    challenge, seed = self.open_session()
                    opened, answer = make_attestation_records(
                        seed,
                        challenge,
                        self.file_digest,
                        self.mapped_digest,
                        manifest=attested,
                    )
                    events = [
                        ("trusted_manifest_loaded", signed_manifest_details(7)),
                        (
                            "collector_attestation_observed",
                            json.loads(answer)["details"],
                        ),
                    ]
                    if order == "attestation first":
                        events.reverse()
                    chain = json.loads(opened)["chain"]
                    records = [opened]
                    for sequence, (event, details) in enumerate(events, start=2):
                        record, chain = make_record(sequence, event, details, chain)
                        records.append(record)
                    split = 3 if order == "one batch" else 2
                    batches = [part for part in (records[:split], records[split:]) if part]
                    previous = seed
                    code = None
                    for number, batch in enumerate(batches, start=1):
                        try:
                            self.store.append_batch(
                                challenge["session_id"],
                                batch_request(previous, batch, number),
                            )
                        except ReceiverError as error:
                            code = error.code
                        previous = json.loads(batch[-1])["chain"]
                    self.assertEqual(
                        code, None if accepted else "manifest_identity_conflict"
                    )

    def test_responses_match_the_collector_vectors(self) -> None:
        cases = [
            line.split(" ")
            for line in (ROOT / "tests/fixtures/attestation_response_cases.txt")
            .read_text(encoding="utf-8")
            .splitlines()
            if not line.startswith("#")
        ]
        self.assertEqual(len(cases), 4)
        for *collector, manifest_format, sequence, build_id, sha256, expected in cases:
            manifest = AttestedManifest(
                manifest_format,
                None if sequence == "-" else int(sequence),
                None if build_id == "-" else build_id,
                None if sha256 == "-" else sha256,
            )
            with self.subTest(manifest=manifest):
                self.assertEqual(attestation_response(*collector, manifest), expected)

    def test_expected_manifest_option_is_validated(self) -> None:
        pins = f"{self.file_digest}:{self.mapped_digest}"
        valid = f"mygame:7:{self.BUILD_ID}"
        for values, message in (
            ([f"other:7:{self.BUILD_ID}"], "no --trusted-collector"),
            ([valid, valid], "duplicated"),
            ([f"mygame:0:{self.BUILD_ID}"], "sequence"),
            ([f"mygame:-7:{self.BUILD_ID}"], "sequence"),
            (["mygame:7:abcd"], "build ID"),
            ([f"{valid}:abcd"], "manifest SHA-256"),
            (["mygame:7"], "3 or 4"),
        ):
            with self.subTest(values=values):
                command = [
                    sys.executable,
                    str(ROOT / "tools/reference_receiver.py"),
                    "--allow-insecure-http",
                    "--trusted-collector",
                    f"mygame:{pins}",
                ]
                for value in values:
                    command += ["--expected-manifest", value]
                result = subprocess.run(
                    command,
                    env={**os.environ, "AC_RECEIVER_TOKEN": "t" * 40},
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
                self.assertEqual(result.returncode, 2)
                self.assertIn("invalid --expected-manifest", result.stderr)
                self.assertIn(message, result.stderr)


class CorrelationRulesTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.store = ReceiverStore(Path(self.temporary.name) / "rules.sqlite3")

    @staticmethod
    def _rule(version: int = 1) -> dict[str, Any]:
        return {
            "rule_id": "kernel-memory-correlation",
            "version": version,
            "required_events": [
                "kernel_thread_start_unlinked",
                "executable_private_region",
            ],
            "window_events": 16,
            "outcome": "suspicious_session",
            "min_samples": 1,
            "max_false_positive_rate": 0.25,
        }

    def _correlated_session(self, seed_byte: int = 0x71) -> str:
        seed_hex = (bytes([seed_byte]) * 32).hex()
        records: list[bytes] = []
        chain = seed_hex
        for sequence, event in enumerate(
            (
                "log_segment_opened",
                "future_unknown_event",
                "kernel_thread_start_unlinked",
                "executable_private_region",
            ),
            start=1,
        ):
            details: dict[str, Any] = {"signal": event}
            if sequence == 1:
                details = {"schema": 5, "chain_seed": seed_hex}
            record, chain = make_record(sequence, event, details, chain)
            records.append(record)
        _, session = self.store.create_session(
            session_request(
                seed_hex,
                client_session_id=f"{seed_byte:02x}" * 16,
                schema_version=5,
            )
        )
        self.store.append_batch(
            session["session_id"], batch_request(seed_hex, records)
        )
        return session["session_id"]

    def test_new_rule_is_audit_only_and_references_inputs(self) -> None:
        status = self.store.install_rule(self._rule())
        self.assertEqual(status["mode"], "audit_only")
        session_id = self._correlated_session()
        decisions = self.store.correlation_decisions(session_id)
        self.assertEqual(len(decisions), 1)
        decision = decisions[0]
        self.assertTrue(decision["audit_only"])
        self.assertEqual(decision["rule_version"], 1)
        self.assertEqual(
            decision["input_event_ids"],
            sorted([f"{session_id}:3", f"{session_id}:4"]),
        )
        with self.store._connect() as connection:
            unknown = connection.execute(
                """
                SELECT raw_json FROM correlation_events
                 WHERE session_id = ? AND event_name = 'future_unknown_event'
                """,
                (session_id,),
            ).fetchone()
        self.assertIsNotNone(unknown)
        assert unknown is not None
        self.assertEqual(json.loads(bytes(unknown["raw_json"]))["seq"], 2)

    def test_promotion_requires_false_positive_threshold(self) -> None:
        self.store.install_rule(self._rule())
        session_id = self._correlated_session()
        decision = self.store.correlation_decisions(session_id)[0]
        self.store.record_decision_feedback(decision["decision_id"], True)
        with self.assertRaises(CorrelationError):
            self.store.promote_rule("kernel-memory-correlation")
        self.store.record_decision_feedback(decision["decision_id"], False)
        promoted = self.store.promote_rule("kernel-memory-correlation")
        self.assertEqual(promoted["mode"], "active")
        self.assertEqual(promoted["false_positive_rate"], 0.0)

    def test_rule_versions_are_immutable_and_rollback_is_audited(self) -> None:
        self.store.install_rule(self._rule(1))
        with self.assertRaises(CorrelationError):
            self.store.install_rule(self._rule(1))
        second = self.store.install_rule(self._rule(2))
        self.assertEqual(second["version"], 2)
        rolled_back = self.store.rollback_rule(
            "kernel-memory-correlation", 1
        )
        self.assertEqual(rolled_back["version"], 1)
        with self.store._connect() as connection:
            actions = [
                row["action"]
                for row in connection.execute(
                    """
                    SELECT action FROM correlation_rule_audit
                     WHERE rule_id = ? ORDER BY audit_id
                    """,
                    ("kernel-memory-correlation",),
                ).fetchall()
            ]
        self.assertEqual(
            actions,
            ["installed_audit_only", "installed_audit_only", "rolled_back"],
        )


def make_manifest_records(
    seed_byte: int, details: dict[str, Any]
) -> tuple[str, list[bytes]]:
    seed = (bytes([seed_byte]) * 32).hex()
    first, chain = make_record(
        1, "log_segment_opened", {"schema": 5, "chain_seed": seed}, seed
    )
    manifest, _ = make_record(2, "trusted_manifest_loaded", details, chain)
    return seed, [first, manifest]


def signed_manifest_details(
    sequence: int, build_id: str = "ab" * 32, application: str = "game"
) -> dict[str, Any]:
    return {
        "manifest_sha256": "11" * 32,
        "entries": 3,
        "trust_source": "offline_signature",
        "manifest_format": "ac-manifest-v2",
        "application": application,
        "build_id": build_id,
        "sequence": sequence,
        "not_before": 1_700_000_000,
        "not_after": 1_900_000_000,
        "key_id": "56475aa75463474c",
        "minimum_sequence": 0,
    }


class ManifestLedgerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.database = Path(self.temporary.name) / "receiver.sqlite3"
        self.store = ReceiverStore(self.database)
        self.next_seed = 0x60

    def deliver(
        self, details: dict[str, Any], store: ReceiverStore | None = None
    ) -> str:
        store = store or self.store
        seed, records = make_manifest_records(self.next_seed, details)
        client_session_id = f"{self.next_seed:02x}" * 16
        self.next_seed += 1
        _, session = store.create_session(
            session_request(seed, client_session_id, schema_version=5)
        )
        store.append_batch(session["session_id"], batch_request(seed, records))
        return str(session["session_id"])

    def assert_rejected(self, details: dict[str, Any], code: str) -> None:
        with self.assertRaises(ReceiverError) as captured:
            self.deliver(details)
        self.assertEqual(captured.exception.code, code)

    def test_signed_manifest_identity_is_recorded(self) -> None:
        session_id = self.deliver(signed_manifest_details(7))
        state = self.store.session_status(session_id)
        self.assertEqual(state["manifest_application"], "game")
        self.assertEqual(state["manifest_sequence"], 7)
        self.assertEqual(state["manifest_build_id"], "ab" * 32)

    def test_lower_sequence_is_rejected_as_rollback(self) -> None:
        self.deliver(signed_manifest_details(8, "cd" * 32))
        self.assert_rejected(signed_manifest_details(7), "manifest_rollback")

    def test_same_sequence_with_different_build_is_a_conflict(self) -> None:
        self.deliver(signed_manifest_details(7))
        self.assert_rejected(
            signed_manifest_details(7, "cd" * 32), "manifest_identity_conflict"
        )

    def test_collector_restart_with_current_manifest_is_accepted(self) -> None:
        self.deliver(signed_manifest_details(7))
        self.deliver(signed_manifest_details(8, "cd" * 32))
        self.deliver(signed_manifest_details(8, "cd" * 32))

    def test_applications_have_independent_ledgers(self) -> None:
        self.deliver(signed_manifest_details(9, application="game"))
        self.deliver(signed_manifest_details(2, application="launcher"))

    def test_ledger_survives_receiver_restart(self) -> None:
        self.deliver(signed_manifest_details(8))
        restarted = ReceiverStore(self.database)
        with self.assertRaises(ReceiverError) as captured:
            self.deliver(signed_manifest_details(7), restarted)
        self.assertEqual(captured.exception.code, "manifest_rollback")

    def test_unsigned_manifest_is_not_ledgered(self) -> None:
        self.deliver(signed_manifest_details(8))
        session_id = self.deliver(
            {
                "manifest_sha256": "11" * 32,
                "entries": 1,
                "trust_source": "control_plane_hash_pin",
                "manifest_format": "ac-manifest-v1",
            }
        )
        self.assertIsNone(self.store.session_status(session_id)["manifest_sequence"])

    def test_malformed_signed_identity_is_rejected(self) -> None:
        for field, value in (
            ("application", "../game"),
            ("sequence", 0),
            ("sequence", True),
            ("build_id", "AB" * 32),
            ("key_id", "xyz"),
        ):
            details = signed_manifest_details(7)
            details[field] = value
            with self.subTest(field=field, value=value):
                self.assert_rejected(details, "manifest_identity_invalid")


class SpoolTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.log = self.directory / "events.jsonl"
        self.database = self.directory / "spool.sqlite3"

    def _write_records(self, records: list[bytes]) -> None:
        self.log.write_bytes(b"\n".join(records) + b"\n")

    def test_spool_batches_and_preserves_exact_records(self) -> None:
        _, records = make_session_records(5)
        self._write_records(records)
        spool = TransportSpool(self.database, self.log, "collector", 1024 * 1024, 3600)
        result = spool.ingest_available(batch_records=2, batch_bytes=64 * 1024)
        self.assertEqual(result.records, 5)
        self.assertEqual(result.batches, 3)
        self.assertEqual(spool.pending_count(), 3)
        first = spool.next_pending_batch()
        self.assertIsNone(first)  # registration is required before delivery

    def test_spool_limit_pauses_without_advancing_cursor(self) -> None:
        _, records = make_session_records(3)
        self._write_records(records)
        spool = TransportSpool(self.database, self.log, "collector", 128, 3600)
        with self.assertRaises(SpoolLimitError):
            spool.ingest_available(batch_records=3, batch_bytes=64 * 1024)
        self.assertEqual(spool.pending_count(), 0)

        resumed = TransportSpool(
            self.database, self.log, "collector", 1024 * 1024, 3600
        )
        result = resumed.ingest_available(batch_records=3, batch_bytes=64 * 1024)
        self.assertEqual(result.records, 3)

    def test_log_rotation_continues_the_same_chain(self) -> None:
        _, records = make_session_records(4)
        self._write_records(records[:2])
        spool = TransportSpool(self.database, self.log, "collector", 1024 * 1024, 3600)
        first = spool.ingest_available(batch_records=8, batch_bytes=64 * 1024)
        self.assertEqual(first.records, 2)

        self.log.rename(Path(f"{self.log}.1"))
        self._write_records(records[2:])
        second = spool.ingest_available(batch_records=8, batch_bytes=64 * 1024)
        self.assertEqual(second.records, 2)

    @staticmethod
    def _patched_identity(device: int | None, inode_offset: int, inode: int | None = None) -> Any:
        """Patch os.fstat so file identities are deterministic across hosts.

        The shipper takes identities from the opened descriptor (issue #36).
        """
        real_fstat = os.fstat

        def patched(descriptor: int) -> Any:
            status = real_fstat(descriptor)
            return SimpleNamespace(
                st_dev=status.st_dev if device is None else device,
                st_ino=(status.st_ino if inode is None else inode) + inode_offset,
                st_size=status.st_size,
                st_mode=status.st_mode,
            )

        return mock.patch.object(os, "fstat", patched)

    def test_wide_windows_file_ids_are_tracked_exactly(self) -> None:
        # Python 3.12+ on Windows reports 128-bit ReFS file IDs through st_ino.
        _, records = make_session_records(4)
        self._write_records(records[:2])
        with self._patched_identity(None, 2**127):
            spool = TransportSpool(
                self.database, self.log, "collector", 1024 * 1024, 3600
            )
            first = spool.ingest_available(batch_records=8, batch_bytes=64 * 1024)
            self.log.rename(Path(f"{self.log}.1"))
            self._write_records(records[2:])
            second = spool.ingest_available(batch_records=8, batch_bytes=64 * 1024)
        self.assertEqual((first.records, second.records), (2, 2))

    def test_legacy_integer_cursor_is_migrated(self) -> None:
        # The legacy schema only ever stored identities that fit SQLite INTEGER.
        _, records = make_session_records(2)
        self._write_records(records)
        with closing(sqlite3.connect(self.database)) as connection:
            connection.execute(
                """
                CREATE TABLE source_cursor (
                    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                    source_path TEXT NOT NULL,
                    device INTEGER NOT NULL,
                    inode INTEGER NOT NULL,
                    byte_offset INTEGER NOT NULL,
                    active_local_session_id TEXT
                )
                """
            )
            connection.execute(
                "INSERT INTO source_cursor VALUES (1, ?, 7, 42, 0, NULL)",
                (str(self.log.resolve()),),
            )
            connection.commit()
        with self._patched_identity(7, 0, inode=42):
            spool = TransportSpool(
                self.database, self.log, "collector", 1024 * 1024, 3600
            )
            result = spool.ingest_available(batch_records=8, batch_bytes=64 * 1024)
        self.assertEqual(result.records, 2)

    def test_appended_collector_restart_creates_a_new_session(self) -> None:
        _, first = make_session_records(2, 0x11)
        _, second = make_session_records(2, 0x22)
        self._write_records(first + second)
        spool = TransportSpool(self.database, self.log, "collector", 1024 * 1024, 3600)
        result = spool.ingest_available(batch_records=8, batch_bytes=64 * 1024)
        self.assertEqual(result.records, 4)
        self.assertEqual(len(spool.unregistered_sessions()), 2)

    def test_end_to_end_delivery_clears_spool_and_sends_heartbeat(self) -> None:
        _, records = make_session_records(5)
        self._write_records(records)
        spool = TransportSpool(self.database, self.log, "collector", 1024 * 1024, 3600)
        spool.ingest_available(batch_records=2, batch_bytes=64 * 1024)
        receiver = ReceiverStore(self.directory / "receiver.sqlite3")
        shipper = TelemetryShipper(spool, DirectStoreClient(receiver))

        registered, delivered, heartbeat = shipper.flush(heartbeat=True)
        self.assertEqual(registered, 1)
        self.assertEqual(delivered, 3)
        self.assertTrue(heartbeat)
        self.assertEqual(spool.pending_count(), 0)

        session = spool.heartbeat_candidate(force=True)
        self.assertIsNotNone(session)
        assert session is not None
        remote = receiver.session_status(session["server_session_id"])
        self.assertEqual(remote["last_batch_seq"], 3)
        self.assertEqual(remote["last_event_seq"], 5)
        self.assertEqual(remote["last_heartbeat_seq"], 1)
        self.assertEqual(remote["chain_head"], session["acknowledged_chain_head"])

    def test_delivery_recovers_from_size_backpressure(self) -> None:
        _, records = make_session_records(8)
        self._write_records(records)
        spool = TransportSpool(self.database, self.log, "collector", 900, 3600)
        receiver = ReceiverStore(self.directory / "receiver.sqlite3")
        shipper = TelemetryShipper(spool, DirectStoreClient(receiver))
        observed_backpressure = False
        reached_end = False

        for _ in range(10):
            try:
                result = spool.ingest_available(
                    batch_records=2, batch_bytes=64 * 1024
                )
                reached_end = result.at_end
            except SpoolLimitError:
                observed_backpressure = True
            shipper.flush(heartbeat=False)
            if reached_end and spool.pending_count() == 0:
                break

        self.assertTrue(observed_backpressure)
        self.assertTrue(reached_end)
        session = spool.heartbeat_candidate(force=True)
        self.assertIsNotNone(session)
        assert session is not None
        remote = receiver.session_status(session["server_session_id"])
        self.assertEqual(remote["last_event_seq"], 8)


class SpoolRotationGenerationTests(unittest.TestCase):
    """Issues #35 and #36: rotated generations and the stat/open race."""

    GENERATIONS = 4

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        # Resolved, because the spool resolves its source path and the open
        # hooks below match on it (/var is a link to /private/var on macOS).
        self.directory = Path(self.temporary.name).resolve()
        self.log = self.directory / "events.jsonl"
        self.database = self.directory / "spool.sqlite3"

    def _generation(self, index: int) -> Path:
        return Path(f"{self.log}.{index}")

    def _rotate(self, records: list[bytes]) -> None:
        """Shift generations upward like ac_logger_rotate_locked in src/log.c."""
        self._generation(self.GENERATIONS).unlink(missing_ok=True)
        for index in range(self.GENERATIONS, 1, -1):
            self._generation(index).unlink(missing_ok=True)
            if self._generation(index - 1).exists():
                self._generation(index - 1).rename(self._generation(index))
        self._generation(1).unlink(missing_ok=True)
        self.log.rename(self._generation(1))
        self.log.write_bytes(b"".join(record + b"\n" for record in records))

    def _append(self, records: list[bytes]) -> None:
        with self.log.open("ab") as handle:
            handle.write(b"".join(record + b"\n" for record in records))

    def _spool(self) -> TransportSpool:
        return TransportSpool(self.database, self.log, "collector", 1024 * 1024, 3600)

    def _ingest(self, spool: TransportSpool, batch_records: int = 8) -> Any:
        return spool.ingest_available(
            batch_records=batch_records, batch_bytes=64 * 1024
        )

    def _deliver(self, spool: TransportSpool) -> tuple[list[str], dict[str, Any]]:
        receiver = ReceiverStore(self.directory / "receiver.sqlite3")
        delivered: list[str] = []

        class RecordingClient(DirectStoreClient):
            def request(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
                response = super().request(path, payload)
                if path.endswith("/batches"):
                    delivered.extend(payload["records"])
                return response

        shipper = TelemetryShipper(spool, RecordingClient(receiver))
        shipper.flush(heartbeat=False)
        self.assertEqual(spool.pending_count(), 0)
        session = spool.heartbeat_candidate(force=True)
        assert session is not None
        return delivered, receiver.session_status(session["server_session_id"])

    @staticmethod
    def _open_hook(hooks: dict[Path, list[Any]]) -> Any:
        """Before the Nth read-open of a path, run the Nth entry of its list
        (None runs nothing). This stands in for a rotation by the collector
        between the shipper's lookups and its open."""
        real_open = Path.open

        def patched(path: Path, mode: str = "r", *arguments: Any, **keywords: Any) -> Any:
            pending = hooks.get(path) if mode == "rb" else None
            hook = pending.pop(0) if pending else None
            if hook is not None:
                hook()
            return real_open(path, mode, *arguments, **keywords)

        return mock.patch.object(Path, "open", patched)

    def test_three_rotations_while_stopped_deliver_every_record_in_order(self) -> None:
        _, records = make_session_records(11)
        self.log.write_bytes(b"".join(record + b"\n" for record in records[:2]))
        first = self._ingest(self._spool())
        self.assertEqual(first.records, 2)

        # The shipper is stopped. The collector finishes events.jsonl (the
        # cursor stays mid-file), then rotates three times; the chain
        # continues across every generation.
        self._append(records[2:3])
        self._rotate(records[3:5])
        self._rotate(records[5:8])
        self._rotate(records[8:11])
        self.assertTrue(self._generation(3).exists())
        self.assertFalse(self._generation(4).exists())

        restarted = self._spool()
        second = self._ingest(restarted, batch_records=2)
        self.assertEqual(second.records, 9)
        self.assertTrue(second.at_end)

        delivered, remote = self._deliver(restarted)
        self.assertEqual(delivered, [record.decode("utf-8") for record in records])
        self.assertEqual(remote["last_event_seq"], 11)
        self.assertEqual(remote["chain_head"], json.loads(records[-1])["chain"])

    def test_rotation_between_stat_and_open_does_not_misread(self) -> None:
        _, records = make_session_records(6)
        self.log.write_bytes(b"".join(record + b"\n" for record in records[:2]))
        spool = self._spool()
        self.assertEqual(self._ingest(spool).records, 2)
        self._append(records[2:4])

        # The old code took identity and size from a stat of the path and
        # then reopened it; rotating in between applied the old offset to
        # the new live file.
        hooks = {self.log: [lambda: self._rotate(records[4:6])]}
        with self._open_hook(hooks):
            result = self._ingest(spool)

        self.assertEqual(hooks[self.log], [])
        self.assertEqual(result.records, 4)
        self.assertTrue(result.at_end)
        delivered, remote = self._deliver(spool)
        self.assertEqual(delivered, [record.decode("utf-8") for record in records])
        self.assertEqual(remote["last_event_seq"], 6)

    def test_rotation_while_advancing_to_the_next_generation(self) -> None:
        _, records = make_session_records(6)
        self.log.write_bytes(b"".join(record + b"\n" for record in records[:2]))
        spool = self._spool()
        self.assertEqual(self._ingest(spool).records, 2)
        self._rotate(records[2:4])

        # The cursor finishes .1 and opens the live file as its successor,
        # but a rotation moves .1 to .2 at that moment. The live file it
        # opened is no longer the successor of the finished file. The first
        # open of the live file is the cursor lookup, the second the
        # successor.
        hooks = {self.log: [None, lambda: self._rotate(records[4:6])]}
        with self._open_hook(hooks):
            result = self._ingest(spool)

        self.assertEqual(hooks[self.log], [])
        self.assertEqual(result.records, 4)
        delivered, remote = self._deliver(spool)
        self.assertEqual(delivered, [record.decode("utf-8") for record in records])
        self.assertEqual(remote["last_event_seq"], 6)

    def test_transient_miss_is_retried_before_reporting_a_gap(self) -> None:
        _, records = make_session_records(4)
        self.log.write_bytes(b"".join(record + b"\n" for record in records[:2]))
        spool = self._spool()
        self.assertEqual(self._ingest(spool).records, 2)
        self._append(records[2:4])
        self._rotate([])

        def unbound() -> None:
            # The name is briefly unbound in the middle of a rotation.
            raise FileNotFoundError(str(self._generation(1)))

        hooks = {self._generation(1): [unbound]}
        with self._open_hook(hooks):
            result = self._ingest(spool)
        self.assertEqual(hooks[self._generation(1)], [])
        self.assertEqual(result.records, 2)
        self.assertTrue(result.at_end)

    def test_generation_beyond_retention_is_still_a_gap(self) -> None:
        _, records = make_session_records(4)
        self.log.write_bytes(b"".join(record + b"\n" for record in records[:2]))
        spool = self._spool()
        self.assertEqual(self._ingest(spool).records, 2)
        self._append(records[2:3])
        self._rotate(records[3:4])
        self._generation(1).unlink()

        with self.assertRaises(SourceGapError):
            self._ingest(spool)


class HttpAuthenticationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        store = ReceiverStore(Path(self.temporary.name) / "receiver.sqlite3")
        self.server = ReceiverHttpServer(("127.0.0.1", 0), store, "t" * 32)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self._stop_server)
        self.endpoint = f"http://127.0.0.1:{self.server.server_port}"
        self.seed, _ = make_session_records(1)

    def _stop_server(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def test_authenticated_http_request_reaches_reference_receiver(self) -> None:
        client = ReceiverClient(
            self.endpoint, "t" * 32, allow_insecure_http=True
        )
        response = client.request("/v1/sessions", session_request(self.seed))
        self.assertEqual(len(response["session_id"]), 32)

    def test_invalid_bearer_token_is_rejected(self) -> None:
        client = ReceiverClient(
            self.endpoint, "x" * 32, allow_insecure_http=True
        )
        with self.assertRaises(RemoteRejectedError) as captured:
            client.request("/v1/sessions", session_request(self.seed))
        self.assertEqual(captured.exception.status, HTTPStatus.UNAUTHORIZED)

    def test_plain_http_requires_explicit_development_override(self) -> None:
        with self.assertRaisesRegex(Exception, "must use HTTPS"):
            ReceiverClient(self.endpoint, "t" * 32)

    def test_server_poll_expires_heartbeat_without_client_request(self) -> None:
        _, response = self.server.store.create_session(session_request(self.seed))
        session_id = response["session_id"]
        deadline = int(
            self.server.store.session_status(session_id)["heartbeat_deadline_ms"]
        )
        with mock.patch("reference_receiver._now_ms", return_value=deadline + 1):
            self.server.service_actions()
            state = self.server.store.session_status(session_id)
        self.assertEqual(state["state"], "heartbeat_timeout")


ENDPOINT_TOKEN = "t" * 32
OPERATOR_TOKEN = "o" * 32


class _ReceiverServerFixture(unittest.TestCase):
    """Runs a ReceiverHttpServer on an ephemeral port for raw-socket tests."""

    def start_server(self, **options: Any) -> ReceiverHttpServer:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        store = ReceiverStore(Path(self.temporary.name) / "receiver.sqlite3")
        server = ReceiverHttpServer(("127.0.0.1", 0), store, ENDPOINT_TOKEN, **options)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        def stop() -> None:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

        self.addCleanup(stop)
        self.port = server.server_port
        return server

    def raw_connection(self) -> socket.socket:
        connection = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        self.addCleanup(connection.close)
        return connection

    @staticmethod
    def read_until_closed(connection: socket.socket, limit: float = 5.0) -> bytes:
        connection.settimeout(limit)
        received = b""
        while True:
            try:
                chunk = connection.recv(65536)
            except (ConnectionResetError, ConnectionAbortedError):
                return received  # Windows reports a server close as a reset
            if not chunk:
                return received
            received += chunk

    def request(
        self, method: str, path: str, token: str | None, body: bytes | None = None
    ) -> tuple[int, dict[str, Any]]:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        headers = {"Content-Type": "application/json"}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        try:
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            return response.status, json.loads(response.read().decode("utf-8"))
        finally:
            connection.close()


@unittest.skipUnless(shutil.which("openssl"), "openssl is required to issue a test certificate")
class ReceiverTlsHandshakeTests(_ReceiverServerFixture):
    def setUp(self) -> None:
        self.certificates = tempfile.TemporaryDirectory()
        self.addCleanup(self.certificates.cleanup)
        directory = Path(self.certificates.name)
        self.cert = directory / "cert.pem"
        key = directory / "key.pem"
        subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(key), "-out", str(self.cert),
                "-subj", "/CN=localhost",
                "-addext", "subjectAltName=IP:127.0.0.1",
                "-days", "1",
            ],
            check=True,
            capture_output=True,
        )
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(self.cert, key)

    def test_stalled_handshake_does_not_block_other_clients(self) -> None:
        self.start_server(ssl_context=self.context, request_timeout=10)
        stalled = self.raw_connection()  # never sends a ClientHello
        client = ReceiverClient(
            f"https://127.0.0.1:{self.port}",
            ENDPOINT_TOKEN,
            ca_file=str(self.cert),
            timeout_seconds=3,
        )
        seed, _ = make_session_records(1)
        started = time.monotonic()
        response = client.request("/v1/sessions", session_request(seed))
        self.assertEqual(len(response["session_id"]), 32)
        self.assertLess(time.monotonic() - started, 3)
        stalled.close()

    def test_stalled_handshake_times_out_and_is_counted(self) -> None:
        server = self.start_server(ssl_context=self.context, request_timeout=0.3)
        stalled = self.raw_connection()
        self.assertEqual(self.read_until_closed(stalled), b"")
        deadline = time.monotonic() + 2
        while server.handshake_failures == 0 and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertEqual(server.handshake_failures, 1)

    def test_plain_http_client_is_refused_and_tls_still_works(self) -> None:
        server = self.start_server(ssl_context=self.context, request_timeout=2)
        plain = self.raw_connection()
        plain.sendall(b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n")
        self.assertFalse(self.read_until_closed(plain).startswith(b"HTTP/"))
        deadline = time.monotonic() + 2
        while server.handshake_failures == 0 and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertEqual(server.handshake_failures, 1)
        client = ReceiverClient(
            f"https://127.0.0.1:{self.port}",
            ENDPOINT_TOKEN,
            ca_file=str(self.cert),
            timeout_seconds=3,
        )
        seed, _ = make_session_records(1)
        response = client.request("/v1/sessions", session_request(seed))
        self.assertEqual(len(response["session_id"]), 32)


class ReceiverConnectionLimitTests(_ReceiverServerFixture):
    def test_body_that_stalls_gets_request_timeout(self) -> None:
        self.start_server(request_timeout=0.3)
        connection = self.raw_connection()
        connection.sendall(
            b"POST /v1/sessions HTTP/1.1\r\nHost: x\r\n"
            b"Authorization: Bearer " + ENDPOINT_TOKEN.encode() + b"\r\n"
            b"Content-Type: application/json\r\nContent-Length: 100\r\n\r\n{"
        )
        response = self.read_until_closed(connection)
        self.assertTrue(response.startswith(b"HTTP/1.1 408"), response[:80])

    def test_trickled_body_is_bounded_by_one_deadline(self) -> None:
        self.start_server(request_timeout=0.5)
        connection = self.raw_connection()
        connection.sendall(
            b"POST /v1/sessions HTTP/1.1\r\nHost: x\r\n"
            b"Authorization: Bearer " + ENDPOINT_TOKEN.encode() + b"\r\n"
            b"Content-Type: application/json\r\nContent-Length: 1000\r\n\r\n"
        )
        started = time.monotonic()
        while time.monotonic() - started < 5:
            # Read the response as soon as it is available, before sending
            # again, so that a reset cannot discard it.
            readable, _, _ = select.select([connection], [], [], 0.1)
            if readable:
                break
            try:
                connection.sendall(b" ")
            except OSError:
                break
        response = self.read_until_closed(connection)
        self.assertTrue(response.startswith(b"HTTP/1.1 408"), response[:80])
        self.assertLess(time.monotonic() - started, 3)

    def test_unauthenticated_large_body_is_not_read(self) -> None:
        self.start_server(request_timeout=10)
        connection = self.raw_connection()
        connection.sendall(
            b"POST /v1/sessions HTTP/1.1\r\nHost: x\r\n"
            b"Content-Type: application/json\r\nContent-Length: 8000000\r\n\r\n"
        )
        started = time.monotonic()
        response = self.read_until_closed(connection)
        self.assertTrue(response.startswith(b"HTTP/1.1 401"), response[:80])
        self.assertLess(time.monotonic() - started, 2)

    def test_connections_over_the_limit_are_closed_without_blocking(self) -> None:
        server = self.start_server(request_timeout=10, max_connections=2)
        idle = [self.raw_connection(), self.raw_connection()]
        time.sleep(0.2)  # let both connections take their slots
        extra = self.raw_connection()
        self.assertEqual(self.read_until_closed(extra, limit=2), b"")
        self.assertGreaterEqual(server.rejected_connections, 1)
        for connection in idle:
            connection.close()
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            try:
                status, _ = self.request("GET", "/healthz", None)
                break
            except (ConnectionError, http.client.RemoteDisconnected):
                time.sleep(0.05)
        self.assertEqual(status, HTTPStatus.OK)

    def test_connection_lifetime_closes_a_slow_header(self) -> None:
        self.start_server(request_timeout=10, connection_lifetime=0.3)
        connection = self.raw_connection()
        connection.sendall(b"GET /healthz HTTP/1.1\r\n")  # headers never finish
        started = time.monotonic()
        self.read_until_closed(connection)
        self.assertLess(time.monotonic() - started, 3)

    def test_bind_does_not_resolve_the_host_name(self) -> None:
        # socket.getfqdn() can block for seconds on some hosts; binding must
        # not depend on reverse DNS.
        with mock.patch("socket.getfqdn", side_effect=AssertionError("getfqdn called")):
            server = self.start_server()
        self.assertEqual(server.server_name, "127.0.0.1")
        status, _ = self.request("GET", "/healthz", None)
        self.assertEqual(status, HTTPStatus.OK)

    def test_invalid_limits_are_rejected(self) -> None:
        store = ReceiverStore(":memory:")
        with self.assertRaises(ValueError):
            ReceiverHttpServer(("127.0.0.1", 0), store, ENDPOINT_TOKEN, max_connections=0)


class ReceiverOperatorCredentialTests(_ReceiverServerFixture):
    RULE = "/v1/rules/rule.absent"

    def test_endpoint_token_cannot_use_operator_routes(self) -> None:
        self.start_server(operator_token=OPERATOR_TOKEN)
        for method, path, body in (
            ("GET", self.RULE, None),
            ("GET", f"/v1/sessions/{'0' * 32}/decisions", None),
            ("POST", "/v1/rules", b"{}"),
            ("POST", f"{self.RULE}/promote", b"{}"),
            ("POST", f"{self.RULE}/rollback", b'{"version":1}'),
            ("POST", f"/v1/decisions/{'0' * 64}/feedback", b'{"false_positive":true}'),
        ):
            with self.subTest(method=method, path=path):
                status, value = self.request(method, path, ENDPOINT_TOKEN, body)
                self.assertEqual(status, HTTPStatus.FORBIDDEN)
                self.assertEqual(value["error"]["code"], "operator_credential_required")

    def test_operator_token_reaches_operator_routes_only(self) -> None:
        self.start_server(operator_token=OPERATOR_TOKEN)
        status, value = self.request("GET", self.RULE, OPERATOR_TOKEN)
        self.assertEqual(status, HTTPStatus.NOT_FOUND)
        self.assertEqual(value["error"]["code"], "correlation_rule_not_found")
        seed, _ = make_session_records(1)
        status, value = self.request(
            "POST",
            "/v1/sessions",
            OPERATOR_TOKEN,
            json.dumps(session_request(seed)).encode(),
        )
        self.assertEqual(status, HTTPStatus.UNAUTHORIZED)

    def test_operator_routes_are_disabled_without_an_operator_token(self) -> None:
        self.start_server()
        status, value = self.request("GET", self.RULE, ENDPOINT_TOKEN)
        self.assertEqual(status, HTTPStatus.FORBIDDEN)
        self.assertEqual(value["error"]["code"], "operator_access_disabled")

    def test_operator_token_must_differ_from_endpoint_token(self) -> None:
        store = ReceiverStore(":memory:")
        with self.assertRaises(ValueError):
            ReceiverHttpServer(
                ("127.0.0.1", 0), store, ENDPOINT_TOKEN, operator_token=ENDPOINT_TOKEN
            )


class ReceiverOperatorRouteAuthenticationTests(_ReceiverServerFixture):
    ROUTES = (
        ("GET", "/v1/rules/rule.absent", None),
        ("POST", "/v1/rules", b"{}"),
        ("POST", "/v1/rules/rule.absent/promote", b"{}"),
        ("POST", "/v1/rules/rule.absent/rollback", b'{"version":1}'),
        ("POST", f"/v1/decisions/{'0' * 64}/feedback", b'{"false_positive":true}'),
    )

    def test_missing_or_unknown_token_is_unauthorized_on_operator_routes(self) -> None:
        self.start_server(operator_token=OPERATOR_TOKEN)
        for token in (None, "x" * 32, f"{OPERATOR_TOKEN}x"):
            for method, path, body in self.ROUTES:
                with self.subTest(token=token, method=method, path=path):
                    status, value = self.request(method, path, token, body)
                    self.assertEqual(status, HTTPStatus.UNAUTHORIZED)
                    self.assertEqual(
                        value["error"]["code"], "authentication_required"
                    )


class ReceiverRequestFramingTests(_ReceiverServerFixture):
    """Content-Length and Content-Type are checked before the body is read."""

    def raw_post(self, headers: bytes, body: bytes = b"") -> bytes:
        connection = self.raw_connection()
        connection.sendall(
            b"POST /v1/sessions HTTP/1.1\r\nHost: x\r\n"
            b"Authorization: Bearer " + ENDPOINT_TOKEN.encode() + b"\r\n"
            + headers + b"\r\n" + body
        )
        return self.read_until_closed(connection)

    def test_missing_content_length_is_length_required(self) -> None:
        self.start_server(request_timeout=5)
        response = self.raw_post(b"Content-Type: application/json\r\n")
        self.assertTrue(response.startswith(b"HTTP/1.1 411"), response[:80])
        self.assertIn(b"content_length_required", response)

    def test_non_numeric_or_negative_content_length_is_bad_request(self) -> None:
        self.start_server(request_timeout=5)
        for length in (b"abc", b"-1", b"1e3"):
            with self.subTest(length=length):
                response = self.raw_post(
                    b"Content-Type: application/json\r\n"
                    b"Content-Length: " + length + b"\r\n"
                )
                self.assertTrue(response.startswith(b"HTTP/1.1 400"), response[:80])
                self.assertIn(b"content_length_invalid", response)

    def test_oversized_content_length_is_refused_unread(self) -> None:
        self.start_server(request_timeout=10)
        started = time.monotonic()
        response = self.raw_post(
            b"Content-Type: application/json\r\n"
            b"Content-Length: " + str(MAX_REQUEST_BYTES + 1).encode() + b"\r\n"
        )
        self.assertTrue(response.startswith(b"HTTP/1.1 413"), response[:80])
        self.assertLess(time.monotonic() - started, 2)

    def test_non_json_content_type_is_unsupported(self) -> None:
        self.start_server(request_timeout=5)
        for content_type in (b"text/plain", b"application/x-www-form-urlencoded"):
            with self.subTest(content_type=content_type):
                response = self.raw_post(
                    b"Content-Type: " + content_type + b"\r\nContent-Length: 2\r\n",
                    b"{}",
                )
                self.assertTrue(response.startswith(b"HTTP/1.1 415"), response[:80])
                self.assertIn(b"content_type_invalid", response)


class ReceiverFailureResponseTests(_ReceiverServerFixture):
    """Every request failure produces an HTTP response, never a dropped socket."""

    def session_body(self) -> bytes:
        seed, _ = make_session_records(1)
        return json.dumps(session_request(seed)).encode()

    def test_nan_and_infinity_are_rejected_as_invalid_json(self) -> None:
        self.start_server()
        for literal in ("NaN", "Infinity", "-Infinity"):
            with self.subTest(literal=literal):
                body = f'{{"protocol_version": {literal}}}'.encode()
                status, value = self.request("POST", "/v1/sessions", ENDPOINT_TOKEN, body)
                self.assertEqual(status, HTTPStatus.BAD_REQUEST)
                self.assertEqual(value["error"]["code"], "json_invalid")

    def test_deeply_nested_json_is_bad_request(self) -> None:
        self.start_server()
        body = b'{"a":' + b"[" * 100000 + b"]" * 100000 + b"}"
        status, value = self.request("POST", "/v1/sessions", ENDPOINT_TOKEN, body)
        self.assertEqual(status, HTTPStatus.BAD_REQUEST)
        # Depending on the Python version, the JSON decoder or a later
        # recursive step reaches the recursion limit first.
        self.assertIn(value["error"]["code"], {"json_invalid", "request_invalid"})

    def test_value_error_while_handling_is_bad_request(self) -> None:
        server = self.start_server()
        body = self.session_body()
        for error in (ValueError("out of range"), RecursionError("too deep")):
            with self.subTest(error=type(error).__name__), mock.patch.object(
                server.store, "create_session", side_effect=error
            ):
                status, value = self.request("POST", "/v1/sessions", ENDPOINT_TOKEN, body)
                self.assertEqual(status, HTTPStatus.BAD_REQUEST)
                self.assertEqual(value["error"]["code"], "request_invalid")

    def test_database_error_is_service_unavailable_with_retry_after(self) -> None:
        server = self.start_server()
        body = self.session_body()
        failure = sqlite3.OperationalError("database is locked")
        log = io.StringIO()
        with mock.patch.object(
            server.store, "create_session", side_effect=failure
        ), mock.patch("sys.stderr", log):
            connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
            self.addCleanup(connection.close)
            connection.request(
                "POST",
                "/v1/sessions",
                body=body,
                headers={
                    "Authorization": f"Bearer {ENDPOINT_TOKEN}",
                    "Content-Type": "application/json",
                },
            )
            response = connection.getresponse()
            value = json.loads(response.read())
        self.assertEqual(response.status, HTTPStatus.SERVICE_UNAVAILABLE)
        self.assertEqual(response.getheader("Retry-After"), "5")
        self.assertEqual(value["error"]["code"], "storage_unavailable")
        self.assertIn("database is locked", log.getvalue())
        status, _ = self.request("POST", "/v1/sessions", ENDPOINT_TOKEN, body)
        self.assertEqual(status, HTTPStatus.CREATED)

    def test_database_error_on_status_route_is_service_unavailable(self) -> None:
        server = self.start_server()
        failure = sqlite3.OperationalError("disk I/O error")
        with mock.patch.object(
            server.store, "session_status", side_effect=failure
        ), mock.patch("sys.stderr", io.StringIO()):
            status, value = self.request(
                "GET", f"/v1/sessions/{'0' * 32}", ENDPOINT_TOKEN
            )
        self.assertEqual(status, HTTPStatus.SERVICE_UNAVAILABLE)
        self.assertEqual(value["error"]["code"], "storage_unavailable")

    def test_unexpected_error_is_internal_error_and_logged(self) -> None:
        server = self.start_server()
        body = self.session_body()
        log = io.StringIO()
        with mock.patch.object(
            server.store, "create_session", side_effect=RuntimeError("bug")
        ), mock.patch("sys.stderr", log):
            status, value = self.request("POST", "/v1/sessions", ENDPOINT_TOKEN, body)
        self.assertEqual(status, HTTPStatus.INTERNAL_SERVER_ERROR)
        self.assertEqual(value["error"]["code"], "internal_error")
        self.assertIn("RuntimeError: bug", log.getvalue())

    def test_expiry_failure_is_logged_and_does_not_stop_the_server(self) -> None:
        server = self.start_server()
        calls = threading.Semaphore(0)

        def locked(*_arguments: Any) -> int:
            calls.release()
            raise sqlite3.OperationalError("database is locked")

        log = io.StringIO()
        with mock.patch.object(
            server.store, "expire_sessions", side_effect=locked
        ), mock.patch("sys.stderr", log):
            # serve_forever polls every 0.5 s: it must survive two failures.
            self.assertTrue(calls.acquire(timeout=5))
            self.assertTrue(calls.acquire(timeout=5))
            server.service_actions()
        self.assertIn("database is locked", log.getvalue())
        status, value = self.request("GET", "/healthz", None)
        self.assertEqual(status, HTTPStatus.OK)
        self.assertEqual(value["status"], "ok")


class FirstAnswerTests(unittest.TestCase):
    """The shipper can read a new session before the collector's first answer.

    The shipper's main() runs here with a clock that only its own sleeps move.
    """

    FILE_DIGEST = "1" * 64
    MAPPED_DIGEST = "2" * 64

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.log = Path(temporary.name) / "events.jsonl"
        self.spool = Path(temporary.name) / "spool.sqlite3"
        self.store = ReceiverStore(
            Path(temporary.name) / "receiver.sqlite3",
            trusted_collectors={
                "test-endpoint": (self.FILE_DIGEST, self.MAPPED_DIGEST)
            },
        )
        self.now = 0.0
        self.clock_reads = 0
        clock = SimpleNamespace(
            monotonic=self._monotonic, sleep=self._sleep, time_ns=time.time_ns
        )
        receiver = SimpleNamespace(request=self._request)
        for patcher in (
            mock.patch.object(telemetry_shipper, "time", clock),
            mock.patch.object(
                telemetry_shipper, "ReceiverClient", return_value=receiver
            ),
            mock.patch.object(telemetry_shipper.signal, "signal"),
            mock.patch.dict(os.environ, {"AC_RECEIVER_TOKEN": "t" * 32}),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def _request(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Answer like ReceiverClient, but without a network."""
        try:
            return DirectStoreClient(self.store).request(path, payload)
        except ReceiverError as error:
            response = {"error": {"code": error.code}}
            raise RemoteRejectedError(error.status, response) from error

    def _monotonic(self) -> float:
        self.clock_reads += 1
        self.assertLess(self.clock_reads, 1000, "the shipper does not stop")
        return self.now

    def _sleep(self, seconds: float) -> None:
        self.now += seconds
        self.slept.append(seconds)
        self._append(self.later.pop(len(self.slept), []))

    def _append(self, records: list[bytes]) -> None:
        with self.log.open("ab") as log:
            log.write(b"".join(record + b"\n" for record in records))

    def _startup_records(self) -> list[bytes]:
        """Reserve a server session; return what its collector logs first."""
        _, challenge = self.store.create_attestation_challenge(
            {"collector_id": "test-endpoint"}
        )
        self.session_id = challenge["session_id"]
        return make_attestation_records(
            os.urandom(32).hex(), challenge, self.FILE_DIGEST, self.MAPPED_DIGEST
        )

    def _ship(
        self,
        *options: str,
        collector_id: str = "test-endpoint",
        later: dict[int, list[bytes]] | None = None,
    ) -> tuple[int, dict[str, Any], str]:
        """Return the exit code, the last cycle and the error output.

        ``later`` holds the records that the collector writes during the
        shipper's first, second, ... sleep.
        """
        self.slept: list[float] = []
        self.later = later or {}
        arguments = [
            "telemetry_shipper.py",
            "--log",
            str(self.log),
            "--spool",
            str(self.spool),
            "--endpoint",
            "https://receiver.invalid",
            "--collector-id",
            collector_id,
            *options,
        ]
        output, errors = io.StringIO(), io.StringIO()
        with mock.patch.object(sys, "argv", arguments), contextlib.redirect_stdout(
            output
        ), contextlib.redirect_stderr(errors):
            code = telemetry_shipper.main()
        cycles = output.getvalue().splitlines() or ["{}"]
        return code, json.loads(cycles[-1]), errors.getvalue()

    def _assert_attested(self, last_event_seq: int) -> None:
        state = self.store.session_status(self.session_id)
        self.assertTrue(state["attestation_verified"])
        self.assertEqual(state["last_event_seq"], last_event_seq)

    def test_once_waits_for_the_first_answer(self) -> None:
        for session in ("first", "later"):
            with self.subTest(session=session):
                records = self._startup_records()
                self._append(records[:1])
                code, _, errors = self._ship("--once", later={3: records[1:]})
                self.assertEqual((code, self.slept), (0, [1.0] * 3), errors)
                self._assert_attested(2)

    def test_poll_interval_is_shorter_only_during_the_wait(self) -> None:
        opened, answer = self._startup_records()
        self._append([opened])
        # A blank line is not a record. It ends the run here.
        code, _, errors = self._ship(
            "--poll-ms", "5000", later={2: [answer], 4: [b""]}
        )
        self.assertEqual((code, self.slept), (5, [1.0, 1.0, 5.0, 5.0]), errors)
        self._assert_attested(2)

    def test_wait_ends_with_the_rejection_if_no_answer_follows(self) -> None:
        for options in ((), ("--once",), ("--once", "--poll-ms", "60000")):
            with self.subTest(options=options):
                self.spool.unlink(missing_ok=True)
                self.log.write_bytes(self._startup_records()[0] + b"\n")
                code, _, errors = self._ship(*options)
                self.assertEqual((code, self.slept), (4, [1.0] * 10), errors)
                self.assertIn("attestation_session_required", errors)

    def test_wait_ends_with_the_delivery_for_an_untrusted_collector(self) -> None:
        self._append(self._startup_records()[:1])
        code, cycle, errors = self._ship("--once", collector_id="untrusted")
        self.assertEqual((code, self.slept), (0, [1.0] * 10), errors)
        self.assertEqual(cycle["pending_batches"], 0)

    def test_answer_is_read_before_the_wait_ends(self) -> None:
        # For example because the computer was asleep.
        records = self._startup_records()
        self._append(records[:1])
        spool = TransportSpool(self.spool, self.log, "test-endpoint")
        shipper = TelemetryShipper(spool, DirectStoreClient(self.store))
        spool.ingest_available()
        self.assertEqual(shipper.register_sessions(), 0)
        self.now += 3600
        self._append(records[1:])
        self.assertEqual(shipper.register_sessions(), 0)
        spool.ingest_available()
        self.assertEqual(shipper.flush(heartbeat=True), (1, 2, True))
        self._assert_attested(2)

    def test_spool_blocked_by_an_earlier_version_recovers(self) -> None:
        # Those tried to register the session at once and left it pending.
        records = self._startup_records()
        self._append(records[:1])
        TransportSpool(self.spool, self.log, "test-endpoint").ingest_available()
        self._append(records[1:])
        code, _, errors = self._ship("--once")
        self.assertEqual((code, self.slept), (0, []), errors)
        self._assert_attested(2)

    def test_answer_after_a_failed_one_is_waited_for(self) -> None:
        opened, answer = self._startup_records()
        failed, chain = make_record(
            2, "collector_attestation_failed", {}, json.loads(opened)["chain"]
        )
        scan, chain = make_record(3, "scan_completed", {"scan_id": 1}, chain)
        answer, _ = make_record(
            4,
            "collector_attestation_observed",
            json.loads(answer)["details"] | {"scan_id": 1},
            chain,
        )
        self._append([opened, failed])
        code, _, errors = self._ship("--once", later={2: [scan, answer]})
        self.assertEqual((code, self.slept), (0, [1.0] * 2), errors)
        self._assert_attested(4)

    def test_session_that_never_answers_is_registered_at_once(self) -> None:
        agent = {"agent": "anticheat-collector"}
        for name, header, following in (
            ("no challenge", agent, ["collector_attestation_unavailable"]),
            ("linux", agent | {"platform": "linux"}, []),
            ("macos", {"platform": "macos"}, []),
        ):
            with self.subTest(name):
                seed = os.urandom(32).hex()
                opened, chain = make_record(
                    1,
                    "log_segment_opened",
                    {**header, "schema": 5, "chain_seed": seed},
                    seed,
                )
                records = [opened]
                for sequence, event in enumerate(following, 2):
                    record, chain = make_record(sequence, event, {}, chain)
                    records.append(record)
                self._append(records)
                code, cycle, errors = self._ship("--once", collector_id="untrusted")
                self.assertEqual((code, self.slept), (0, []), errors)
                self.assertEqual(cycle["pending_batches"], 0)

    def test_other_rejections_are_not_retried(self) -> None:
        self._append(self._startup_records())
        expired = int(time.time() * 1000) + 3_600_000
        with mock.patch("reference_receiver._now_ms", return_value=expired):
            code, _, errors = self._ship()
        self.assertEqual((code, self.slept), (4, []))
        self.assertIn("session_reservation_invalid", errors)

    def test_once_waits_for_one_session_only(self) -> None:
        sessions = [self._startup_records()[:1] for _ in range(4)]
        self._append(sessions[0])
        code, cycle, errors = self._ship(
            "--once",
            collector_id="untrusted",
            later=dict(enumerate(sessions[1:], 1)),
        )
        self.assertEqual((code, self.slept), (0, [1.0]), errors)
        self.assertEqual(cycle["pending_batches"], 1)

    def test_wait_is_bounded_while_the_spool_is_too_old_to_grow(self) -> None:
        self._append(self._startup_records()[:1])
        spool = TransportSpool(self.spool, self.log, "test-endpoint")
        spool.ingest_available()
        with closing(sqlite3.connect(self.spool)) as connection:
            connection.execute("UPDATE pending_batches SET created_at_ms = 0")
            connection.commit()
        code, _, errors = self._ship("--once")
        self.assertEqual((code, self.slept), (4, [1.0] * 10))
        self.assertIn("transport backpressure", errors)
        self.assertIn("attestation_session_required", errors)


class ShipperProcessTests(_ReceiverServerFixture):
    """Runs the receiver and the shipper as separate processes."""

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)

    def _start(self, tool: str, *options: str) -> subprocess.Popen[str]:
        process = subprocess.Popen(
            [
                sys.executable,
                str(ROOT / "tools" / tool),
                "--allow-insecure-http",
                *options,
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            env={**os.environ, "AC_RECEIVER_TOKEN": ENDPOINT_TOKEN},
        )

        def stop() -> None:
            process.kill()
            process.communicate()

        self.addCleanup(stop)
        return process

    def _read_until(self, shipper: subprocess.Popen[str], **expected: int) -> None:
        """Read the shipper's output up to a cycle that reports these numbers."""
        assert shipper.stdout is not None
        output = ""
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            line = shipper.stdout.readline()
            output += line
            if not line.startswith("{"):
                break  # An error message, or the end of the process.
            if expected.items() <= json.loads(line).items():
                return
        self.fail(f"no cycle with {expected} in the output:\n{output}")

    def test_log_read_before_the_first_answer(self) -> None:
        receiver = self._start(
            "reference_receiver.py",
            "--database",
            str(self.directory / "receiver.sqlite3"),
            "--port",
            "0",
            "--trusted-collector",
            f"test-endpoint:{'1' * 64}:{'2' * 64}",
        )
        assert receiver.stdout is not None
        listening = re.search(r"http://127\.0\.0\.1:(\d+)", receiver.stdout.readline())
        assert listening is not None
        self.port = int(listening.group(1))
        log = self.directory / "events.jsonl"
        log.touch()
        shipper = self._start(
            "telemetry_shipper.py",
            "--log",
            str(log),
            "--spool",
            str(self.directory / "spool.sqlite3"),
            "--endpoint",
            listening.group(0),
            "--collector-id",
            "test-endpoint",
            "--poll-ms",
            "100",
        )

        # The collector is started twice and appends to the same log.
        for seed in ("3" * 64, "4" * 64):
            _, challenge = self.request(
                "POST",
                "/v1/attestations/challenges",
                ENDPOINT_TOKEN,
                b'{"collector_id":"test-endpoint"}',
            )
            opened, answer = make_attestation_records(
                seed, challenge, "1" * 64, "2" * 64
            )
            with log.open("ab") as file:
                file.write(opened + b"\n")
            self._read_until(shipper, records_spooled=1, pending_batches=1)
            with log.open("ab") as file:
                file.write(answer + b"\n")
            self._read_until(shipper, sessions_registered=1, pending_batches=0)
            _, state = self.request(
                "GET", f"/v1/sessions/{challenge['session_id']}", ENDPOINT_TOKEN
            )
            self.assertTrue(state["attestation_verified"])
            self.assertEqual(state["last_event_seq"], 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
