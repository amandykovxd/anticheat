#!/usr/bin/env python3
"""Reference authenticated receiver for remotely anchored telemetry batches."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import ssl
import socket
import socketserver
import sys
import threading
import time
import traceback
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, NamedTuple

from transport_common import (
    CHAIN_ALGORITHM,
    CLIENT_SESSION_ID_RE,
    PROTOCOL_VERSION,
    SESSION_ID_RE,
    SUPPORTED_SCHEMA_VERSIONS,
    ProtocolError,
    canonical_json,
    payload_digest,
    require_integer,
    require_sha256,
    require_string,
    verify_batch_records,
)
from correlation_rules import CorrelationEngine, CorrelationError


MAX_REQUEST_BYTES = 8 * 1024 * 1024
# An unauthenticated request body is drained only up to this size, so that the
# client still reads the 401; anything larger closes the connection unread.
MAX_UNAUTHENTICATED_DRAIN_BYTES = 64 * 1024
# Seconds a client should wait before retrying after a database failure.
STORAGE_RETRY_AFTER_SECONDS = 5
DEFAULT_REQUEST_TIMEOUT_SECONDS = 15.0
DEFAULT_CONNECTION_LIFETIME_SECONDS = 120.0
DEFAULT_MAX_CONNECTIONS = 64
MAX_BATCH_RECORDS = 512
SESSION_PATH = re.compile(r"^/v1/sessions/([0-9a-f]{32})$")
BATCH_PATH = re.compile(r"^/v1/sessions/([0-9a-f]{32})/batches$")
HEARTBEAT_PATH = re.compile(r"^/v1/sessions/([0-9a-f]{32})/heartbeat$")
SESSION_DECISIONS_PATH = re.compile(
    r"^/v1/sessions/([0-9a-f]{32})/decisions$"
)
RULE_PATH = re.compile(r"^/v1/rules/([a-z][a-z0-9_.-]{2,63})$")
RULE_PROMOTE_PATH = re.compile(
    r"^/v1/rules/([a-z][a-z0-9_.-]{2,63})/promote$"
)
RULE_ROLLBACK_PATH = re.compile(
    r"^/v1/rules/([a-z][a-z0-9_.-]{2,63})/rollback$"
)
DECISION_FEEDBACK_PATH = re.compile(
    r"^/v1/decisions/([0-9a-f]{64})/feedback$"
)
SESSION_TERMINAL_PATH = re.compile(
    r"^/v1/sessions/([0-9a-f]{32})/terminal$"
)
ATTESTATION_CHALLENGE_PATH = "/v1/attestations/challenges"
ATTESTATION_CHALLENGE_BYTES = 16
ATTESTATION_NONCE_BYTES = 32
SIGNED_MANIFEST_FORMAT = "ac-manifest-v2"
# manifest_format of an attestation event and its format byte in the response.
ATTESTED_MANIFEST_FORMATS = {
    "none": 0,
    "ac-manifest-v1": 1,
    SIGNED_MANIFEST_FORMAT: 2,
}
MANIFEST_APPLICATION_RE = re.compile(r"[A-Za-z0-9._-]{1,64}")
MANIFEST_KEY_ID_RE = re.compile(r"[0-9a-f]{16}")
SESSION_TERMINAL_STATES = frozenset(
    {
        "clean_shutdown",
        "target_exit",
        "collector_loss",
        "shipper_loss",
        "heartbeat_timeout",
        "restart_budget_exhausted",
    }
)


class _ClosingConnection(sqlite3.Connection):
    """Commit or roll back a context, then release its OS file handle."""

    def __exit__(self, *arguments: Any) -> bool | None:
        try:
            return super().__exit__(*arguments)
        finally:
            self.close()


class ReceiverError(RuntimeError):
    def __init__(
        self,
        status: int,
        code: str,
        message: str,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.details = details or {}


class AttestedManifest(NamedTuple):
    """The manifest a version 3 attestation response covers."""

    format: str
    sequence: int | None = None
    build_id: str | None = None
    sha256: str | None = None


class ExpectedManifest(NamedTuple):
    """The signed manifest a trusted collector must have loaded."""

    minimum_sequence: int
    build_id: str
    sha256: str | None = None


def attestation_response(
    challenge_id: str,
    nonce: str,
    session_id: str,
    collector_version: str,
    collector_build_id: str,
    file_sha256: str,
    observed_mapped_sha256: str,
    manifest: AttestedManifest | None,
) -> str:
    """Recompute a collector's response to a challenge.

    Without a manifest this is the version 2 response, which does not cover
    one; "no manifest loaded" is a version 3 response with the format "none".
    src/attestation_response.h defines the version 3 layout.
    """
    version = collector_version.encode("utf-8")
    fields = [
        b"ac-collector-attestation-v2"
        if manifest is None
        else b"ac-collector-attestation-v3",
        bytes.fromhex(challenge_id),
        bytes.fromhex(nonce),
        bytes.fromhex(session_id),
        bytes([len(version)]),
        version,
        bytes.fromhex(collector_build_id),
        bytes.fromhex(file_sha256),
        bytes.fromhex(observed_mapped_sha256),
    ]
    if manifest is not None:
        fields += [
            bytes([ATTESTED_MANIFEST_FORMATS[manifest.format]]),
            (manifest.sequence or 0).to_bytes(8, "big"),
            bytes.fromhex(manifest.build_id or "00" * 32),
            bytes.fromhex(manifest.sha256 or "00" * 32),
        ]
    return hashlib.sha256(b"".join(fields)).hexdigest()


def _attested_manifest(details: dict[str, Any]) -> AttestedManifest | None:
    """Read the manifest identity of an attestation event.

    None is a version 2 response, which collectors up to 0.6.0 send without a
    response_version. A field the response does not cover must be null. That is
    every manifest field in version 2; version 3 hashes a field that the format
    does not have as zeros.
    """
    version = require_integer(
        details.get("response_version", 2), "details.response_version", 2, 3
    )
    if version == 2:
        if any(
            name.startswith("manifest_") and value is not None
            for name, value in details.items()
        ):
            raise ProtocolError("a version 2 response does not cover a manifest")
        return None
    manifest_format = require_string(
        details.get("manifest_format"), "details.manifest_format", 32
    )
    if manifest_format not in ATTESTED_MANIFEST_FORMATS:
        raise ProtocolError("details.manifest_format is not supported")
    manifest = AttestedManifest(manifest_format)
    if manifest_format != "none":
        manifest = manifest._replace(
            sha256=require_sha256(
                details.get("manifest_sha256"), "details.manifest_sha256"
            )
        )
    if manifest_format == SIGNED_MANIFEST_FORMAT:
        manifest = manifest._replace(
            sequence=require_integer(
                details.get("manifest_sequence"), "details.manifest_sequence", 1
            ),
            build_id=require_sha256(
                details.get("manifest_build_id"), "details.manifest_build_id"
            ),
        )
    for field in ("sequence", "build_id", "sha256"):
        if details.get(f"manifest_{field}") != getattr(manifest, field):
            raise ProtocolError(
                f"details.manifest_{field} must be null for {manifest_format}"
            )
    return manifest


def _reject_json_constant(name: str) -> Any:
    """Reject the non-standard NaN, Infinity and -Infinity JSON literals."""
    raise ValueError(f"JSON constant {name} is not allowed")


def _now_ms() -> int:
    return time.time_ns() // 1_000_000


class ReceiverStore:
    """SQLite-backed append-only session, batch, and heartbeat state."""

    def __init__(
        self,
        database: str | Path,
        heartbeat_interval_ms: int = 15_000,
        trusted_collectors: dict[str, tuple[str, ...]] | None = None,
        attestation_ttl_ms: int = 300_000,
        expected_manifests: dict[str, ExpectedManifest] | None = None,
    ):
        self.database = str(database)
        self.heartbeat_interval_ms = heartbeat_interval_ms
        self.trusted_collectors = trusted_collectors or {}
        self.attestation_ttl_ms = attestation_ttl_ms
        self.expected_manifests = expected_manifests or {}
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(
            self.database,
            timeout=10.0,
            factory=_ClosingConnection,
        )
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 10000")
        return connection

    def _initialize(self) -> None:
        with self._connect() as connection:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS sessions (
                    session_id TEXT PRIMARY KEY,
                    client_session_id TEXT NOT NULL UNIQUE,
                    collector_id TEXT NOT NULL,
                    protocol_version INTEGER NOT NULL,
                    schema_version INTEGER NOT NULL,
                    chain_algorithm TEXT NOT NULL,
                    chain_seed TEXT NOT NULL,
                    chain_head TEXT NOT NULL,
                    last_event_seq INTEGER NOT NULL DEFAULT 0,
                    last_batch_seq INTEGER NOT NULL DEFAULT 0,
                    last_heartbeat_seq INTEGER NOT NULL DEFAULT 0,
                    attestation_verified INTEGER NOT NULL DEFAULT 0,
                    attestation_challenge_id TEXT,
                    state TEXT NOT NULL DEFAULT 'active',
                    state_reason TEXT,
                    heartbeat_deadline_ms INTEGER NOT NULL DEFAULT 0,
                    terminal_at_ms INTEGER,
                    restart_count INTEGER NOT NULL DEFAULT 0,
                    terminal_details_json TEXT NOT NULL DEFAULT '{}',
                    created_at_ms INTEGER NOT NULL,
                    updated_at_ms INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS batches (
                    session_id TEXT NOT NULL,
                    batch_seq INTEGER NOT NULL,
                    request_sha256 TEXT NOT NULL,
                    first_event_seq INTEGER NOT NULL,
                    last_event_seq INTEGER NOT NULL,
                    previous_chain TEXT NOT NULL,
                    chain_head TEXT NOT NULL,
                    record_count INTEGER NOT NULL,
                    payload BLOB NOT NULL,
                    received_at_ms INTEGER NOT NULL,
                    PRIMARY KEY (session_id, batch_seq),
                    FOREIGN KEY (session_id) REFERENCES sessions(session_id)
                );
                CREATE TABLE IF NOT EXISTS heartbeats (
                    session_id TEXT NOT NULL,
                    heartbeat_seq INTEGER NOT NULL,
                    request_sha256 TEXT NOT NULL,
                    last_batch_seq INTEGER NOT NULL,
                    last_event_seq INTEGER NOT NULL,
                    chain_head TEXT NOT NULL,
                    received_at_ms INTEGER NOT NULL,
                    PRIMARY KEY (session_id, heartbeat_seq),
                    FOREIGN KEY (session_id) REFERENCES sessions(session_id)
                );
                CREATE TABLE IF NOT EXISTS attestation_challenges (
                    challenge_id TEXT PRIMARY KEY,
                    collector_id TEXT NOT NULL,
                    nonce TEXT NOT NULL,
                    reserved_session_id TEXT,
                    expires_at_ms INTEGER NOT NULL,
                    consumed_session_id TEXT,
                    validated_at_ms INTEGER,
                    created_at_ms INTEGER NOT NULL,
                    FOREIGN KEY (consumed_session_id) REFERENCES sessions(session_id)
                );
                """
            )
            columns = {
                row["name"]
                for row in connection.execute("PRAGMA table_info(sessions)").fetchall()
            }
            if "attestation_verified" not in columns:
                connection.execute(
                    "ALTER TABLE sessions ADD COLUMN attestation_verified "
                    "INTEGER NOT NULL DEFAULT 0"
                )
            if "attestation_challenge_id" not in columns:
                connection.execute(
                    "ALTER TABLE sessions ADD COLUMN attestation_challenge_id TEXT"
                )
            session_migrations = {
                "attested_manifest_json": "TEXT",
                "manifest_application": "TEXT",
                "manifest_sequence": "INTEGER",
                "manifest_build_id": "TEXT",
                "state": "TEXT NOT NULL DEFAULT 'active'",
                "state_reason": "TEXT",
                "heartbeat_deadline_ms": "INTEGER NOT NULL DEFAULT 0",
                "terminal_at_ms": "INTEGER",
                "restart_count": "INTEGER NOT NULL DEFAULT 0",
                "terminal_details_json": "TEXT NOT NULL DEFAULT '{}'",
            }
            for column, declaration in session_migrations.items():
                if column not in columns:
                    connection.execute(
                        f"ALTER TABLE sessions ADD COLUMN {column} {declaration}"
                    )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS session_transitions (
                    transition_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id TEXT NOT NULL,
                    previous_state TEXT NOT NULL,
                    next_state TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    restart_count INTEGER NOT NULL,
                    details_json TEXT NOT NULL DEFAULT '{}',
                    created_at_ms INTEGER NOT NULL,
                    FOREIGN KEY (session_id) REFERENCES sessions(session_id)
                )
                """
            )
            transition_columns = {
                row["name"]
                for row in connection.execute(
                    "PRAGMA table_info(session_transitions)"
                ).fetchall()
            }
            if "details_json" not in transition_columns:
                connection.execute(
                    "ALTER TABLE session_transitions ADD COLUMN details_json "
                    "TEXT NOT NULL DEFAULT '{}'"
                )
            challenge_columns = {
                row["name"]
                for row in connection.execute(
                    "PRAGMA table_info(attestation_challenges)"
                ).fetchall()
            }
            if "reserved_session_id" not in challenge_columns:
                connection.execute(
                    "ALTER TABLE attestation_challenges "
                    "ADD COLUMN reserved_session_id TEXT"
                )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS manifest_ledger (
                    application TEXT PRIMARY KEY,
                    highest_sequence INTEGER NOT NULL,
                    build_id TEXT NOT NULL,
                    key_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    updated_at_ms INTEGER NOT NULL
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS manifest_versions (
                    application TEXT NOT NULL,
                    sequence INTEGER NOT NULL,
                    build_id TEXT NOT NULL,
                    first_session_id TEXT NOT NULL,
                    first_seen_at_ms INTEGER NOT NULL,
                    PRIMARY KEY (application, sequence)
                )
                """
            )
            CorrelationEngine.initialize(connection)

    def create_attestation_challenge(
        self, request: dict[str, Any]
    ) -> tuple[int, dict[str, Any]]:
        try:
            collector_id = require_string(
                request.get("collector_id"), "collector_id", 255
            )
        except ProtocolError as error:
            raise ReceiverError(
                HTTPStatus.BAD_REQUEST, "request_invalid", str(error)
            ) from error
        if collector_id not in self.trusted_collectors:
            raise ReceiverError(
                HTTPStatus.FORBIDDEN,
                "collector_not_trusted",
                "collector identity is not registered for attestation",
            )

        now = _now_ms()
        challenge_id = secrets.token_hex(ATTESTATION_CHALLENGE_BYTES)
        nonce = secrets.token_hex(ATTESTATION_NONCE_BYTES)
        session_id = secrets.token_hex(16)
        expires_at_ms = now + self.attestation_ttl_ms
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO attestation_challenges (
                    challenge_id, collector_id, nonce, reserved_session_id,
                    expires_at_ms, created_at_ms
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    challenge_id,
                    collector_id,
                    nonce,
                    session_id,
                    expires_at_ms,
                    now,
                ),
            )
        return HTTPStatus.CREATED, {
            "challenge_id": challenge_id,
            "nonce": nonce,
            "session_id": session_id,
            "expires_at_ms": expires_at_ms,
            "algorithm": "sha256",
        }

    def _validate_attestations(
        self,
        connection: sqlite3.Connection,
        session: sqlite3.Row,
        records: list[Any],
        now: int,
    ) -> None:
        trusted = self.trusted_collectors.get(session["collector_id"])
        if trusted is None:
            return

        for record in records:
            if record.event != "collector_attestation_observed":
                continue
            try:
                details = record.document.get("details")
                if not isinstance(details, dict):
                    raise ProtocolError("attestation details must be an object")
                challenge_id = require_string(
                    details.get("challenge_id"), "details.challenge_id", 32
                )
                if (
                    len(challenge_id) != ATTESTATION_CHALLENGE_BYTES * 2
                    or challenge_id.lower() != challenge_id
                ):
                    raise ProtocolError("details.challenge_id has an invalid format")
                try:
                    bytes.fromhex(challenge_id)
                except ValueError as error:
                    raise ProtocolError(
                        "details.challenge_id has an invalid format"
                    ) from error
                nonce_sha256 = require_sha256(
                    details.get("nonce_sha256"), "details.nonce_sha256"
                )
                file_sha256 = require_sha256(
                    details.get("file_sha256"), "details.file_sha256"
                )
                expected_mapped = require_sha256(
                    details.get("expected_mapped_sha256"),
                    "details.expected_mapped_sha256",
                )
                observed_mapped = require_sha256(
                    details.get("observed_mapped_sha256"),
                    "details.observed_mapped_sha256",
                )
                response_sha256 = require_sha256(
                    details.get("response_sha256"), "details.response_sha256"
                )
                attested_session_id = require_string(
                    details.get("server_session_id"),
                    "details.server_session_id",
                    32,
                )
                if SESSION_ID_RE.fullmatch(attested_session_id) is None:
                    raise ProtocolError(
                        "details.server_session_id has an invalid format"
                    )
                collector_version = require_string(
                    details.get("collector_version"),
                    "details.collector_version",
                    64,
                )
                collector_build_id = require_sha256(
                    details.get("collector_build_id"),
                    "details.collector_build_id",
                )
                manifest = _attested_manifest(details)
                if details.get("mapped_matches_disk") is not True:
                    raise ProtocolError("mapped collector image does not match disk")
                if details.get("complete") is not True:
                    raise ProtocolError("collector attestation is incomplete")
            except ProtocolError as error:
                raise ReceiverError(
                    HTTPStatus.UNPROCESSABLE_ENTITY,
                    "collector_attestation_invalid",
                    str(error),
                ) from error

            challenge = connection.execute(
                "SELECT * FROM attestation_challenges WHERE challenge_id = ?",
                (challenge_id,),
            ).fetchone()
            if challenge is None or challenge["collector_id"] != session["collector_id"]:
                raise ReceiverError(
                    HTTPStatus.UNPROCESSABLE_ENTITY,
                    "collector_attestation_invalid",
                    "attestation challenge is unknown for this collector",
                )
            if (
                challenge["reserved_session_id"] != session["session_id"]
                or not hmac.compare_digest(
                    attested_session_id, session["session_id"]
                )
            ):
                raise ReceiverError(
                    HTTPStatus.CONFLICT,
                    "collector_attestation_wrong_session",
                    "attestation challenge is bound to a different server session",
                )
            consumed = challenge["consumed_session_id"]
            if challenge["expires_at_ms"] < now and consumed is None:
                raise ReceiverError(
                    HTTPStatus.UNPROCESSABLE_ENTITY,
                    "collector_attestation_expired",
                    "attestation challenge has expired",
                )

            trusted_file, trusted_mapped = trusted[:2]
            trusted_version = trusted[2] if len(trusted) >= 3 else "0.4.0"
            trusted_build_id = trusted[3] if len(trusted) >= 4 else trusted_file
            expected_nonce_digest = hashlib.sha256(
                bytes.fromhex(challenge["nonce"])
            ).hexdigest()
            expected_response = attestation_response(
                challenge_id,
                challenge["nonce"],
                session["session_id"],
                collector_version,
                collector_build_id,
                file_sha256,
                observed_mapped,
                manifest,
            )
            identity_matches = (
                hmac.compare_digest(file_sha256, trusted_file)
                and hmac.compare_digest(collector_version, trusted_version)
                and hmac.compare_digest(collector_build_id, trusted_build_id)
                and hmac.compare_digest(expected_mapped, trusted_mapped)
                and hmac.compare_digest(observed_mapped, trusted_mapped)
                and hmac.compare_digest(expected_mapped, observed_mapped)
                and hmac.compare_digest(nonce_sha256, expected_nonce_digest)
                and hmac.compare_digest(response_sha256, expected_response)
            )
            if not identity_matches:
                raise ReceiverError(
                    HTTPStatus.UNPROCESSABLE_ENTITY,
                    "collector_attestation_invalid",
                    "collector identity or nonce response is invalid",
                )
            self._require_expected_manifest(session["collector_id"], manifest)
            attested_manifest = (
                None
                if manifest is None
                else canonical_json(manifest._asdict()).decode("utf-8")
            )

            if consumed is not None:
                # The collector answers its challenge again after every scan.
                # The nonce is the same, so this proves nothing new and changes
                # nothing. The first answer may be in this batch: read what it
                # stored, not the session as it was before the batch.
                first = self._load_session(connection, session["session_id"])
                if attested_manifest != first["attested_manifest_json"]:
                    raise ReceiverError(
                        HTTPStatus.CONFLICT,
                        "manifest_identity_conflict",
                        "the session attested a different manifest before",
                    )
                continue

            connection.execute(
                """
                UPDATE attestation_challenges
                   SET consumed_session_id = ?, validated_at_ms = ?
                 WHERE challenge_id = ?
                """,
                (session["session_id"], now, challenge_id),
            )
            connection.execute(
                """
                UPDATE sessions
                   SET attestation_verified = 1, attestation_challenge_id = ?,
                       attested_manifest_json = ?,
                       state = 'active', heartbeat_deadline_ms = ?
                 WHERE session_id = ?
                """,
                (
                    challenge_id,
                    attested_manifest,
                    now + self.heartbeat_interval_ms * 2,
                    session["session_id"],
                ),
            )

    def _require_expected_manifest(
        self, collector_id: str, manifest: AttestedManifest | None
    ) -> None:
        """Compare an authentic response with the manifest configured for it."""
        expected = self.expected_manifests.get(collector_id)
        if expected is None:
            return
        if manifest is None:
            code = "collector_attestation_downgraded"
            message = "a version 2 response does not say which manifest was loaded"
        elif manifest.format != SIGNED_MANIFEST_FORMAT:
            code = "collector_attestation_manifest_missing"
            message = "the collector did not load a signed manifest"
        elif manifest.sequence < expected.minimum_sequence:
            code = "collector_attestation_manifest_rollback"
            message = "the collector loaded a manifest older than the expected one"
        elif manifest.build_id != expected.build_id or (
            expected.sha256 is not None and manifest.sha256 != expected.sha256
        ):
            code = "collector_attestation_manifest_mismatch"
            message = "the collector loaded a manifest for a different build"
        else:
            return
        raise ReceiverError(HTTPStatus.UNPROCESSABLE_ENTITY, code, message)

    @staticmethod
    def _require_one_manifest(session: sqlite3.Row) -> None:
        """Reject a session whose attested manifest is not the one it reported.

        The ledger checks what trusted_manifest_loaded reports, so without
        this it would not say anything about the manifest that was attested.
        """
        if (
            session["attested_manifest_json"] is None
            or session["manifest_application"] is None
        ):
            return
        attested = json.loads(session["attested_manifest_json"])
        if (
            attested["sequence"] != session["manifest_sequence"]
            or attested["build_id"] != session["manifest_build_id"]
        ):
            raise ReceiverError(
                HTTPStatus.CONFLICT,
                "manifest_identity_conflict",
                "the attested manifest is not the signed manifest the session reported",
            )

    @staticmethod
    def _session_response(row: sqlite3.Row, duplicate: bool) -> dict[str, Any]:
        return {
            "protocol_version": PROTOCOL_VERSION,
            "session_id": row["session_id"],
            "heartbeat_interval_ms": 15_000,
            "next_batch_seq": row["last_batch_seq"] + 1,
            "next_event_seq": row["last_event_seq"] + 1,
            "chain_head": row["chain_head"],
            "duplicate": duplicate,
        }

    def create_session(self, request: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        try:
            protocol_version = require_integer(
                request.get("protocol_version"), "protocol_version", 1
            )
            if protocol_version != PROTOCOL_VERSION:
                raise ReceiverError(
                    HTTPStatus.UNPROCESSABLE_ENTITY,
                    "protocol_version_unsupported",
                    "the requested transport protocol is not supported",
                    {"supported": [PROTOCOL_VERSION]},
                )
            schema_version = require_integer(
                request.get("schema_version"), "schema_version", 1
            )
            if schema_version not in SUPPORTED_SCHEMA_VERSIONS:
                raise ReceiverError(
                    HTTPStatus.UNPROCESSABLE_ENTITY,
                    "schema_version_unsupported",
                    "the requested event schema is not supported",
                    {"supported": sorted(SUPPORTED_SCHEMA_VERSIONS)},
                )
            client_session_id = require_string(
                request.get("client_session_id"), "client_session_id", 64
            )
            if CLIENT_SESSION_ID_RE.fullmatch(client_session_id) is None:
                raise ProtocolError("client_session_id has an invalid format")
            collector_id = require_string(
                request.get("collector_id"), "collector_id", 255
            )
            chain_algorithm = require_string(
                request.get("chain_algorithm"), "chain_algorithm", 32
            )
            if chain_algorithm != CHAIN_ALGORITHM:
                raise ProtocolError("chain_algorithm must be sha256")
            chain_seed = require_sha256(request.get("chain_seed"), "chain_seed")
            requested_session_id_value = request.get("requested_session_id")
            requested_session_id = None
            if requested_session_id_value is not None:
                requested_session_id = require_string(
                    requested_session_id_value, "requested_session_id", 32
                )
                if SESSION_ID_RE.fullmatch(requested_session_id) is None:
                    raise ProtocolError("requested_session_id has an invalid format")
        except ProtocolError as error:
            raise ReceiverError(
                HTTPStatus.BAD_REQUEST, "request_invalid", str(error)
            ) from error

        now = _now_ms()
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                "SELECT * FROM sessions WHERE client_session_id = ?",
                (client_session_id,),
            ).fetchone()
            if existing is not None:
                immutable = (
                    existing["collector_id"] == collector_id
                    and existing["protocol_version"] == protocol_version
                    and existing["schema_version"] == schema_version
                    and existing["chain_algorithm"] == chain_algorithm
                    and existing["chain_seed"] == chain_seed
                )
                if not immutable:
                    raise ReceiverError(
                        HTTPStatus.CONFLICT,
                        "client_session_conflict",
                        "client_session_id was already registered with different metadata",
                    )
                response = self._session_response(existing, True)
                response["heartbeat_interval_ms"] = self.heartbeat_interval_ms
                return HTTPStatus.OK, response

            if requested_session_id is not None:
                reservation = connection.execute(
                    """
                    SELECT collector_id, expires_at_ms, consumed_session_id
                      FROM attestation_challenges
                     WHERE reserved_session_id = ?
                    """,
                    (requested_session_id,),
                ).fetchone()
                # consumed_session_id is only set once attestation is anchored,
                # so a second registration that claims the same reservation
                # before then must be caught here rather than by the
                # sessions primary key (which would surface as a 503).
                already_claimed = (
                    connection.execute(
                        "SELECT 1 FROM sessions WHERE session_id = ?",
                        (requested_session_id,),
                    ).fetchone()
                    is not None
                )
                if (
                    reservation is None
                    or reservation["collector_id"] != collector_id
                    or reservation["expires_at_ms"] < now
                    or reservation["consumed_session_id"] is not None
                    or already_claimed
                ):
                    raise ReceiverError(
                        HTTPStatus.CONFLICT,
                        "session_reservation_invalid",
                        "requested server session is absent, expired, or already used",
                    )
                session_id = requested_session_id
            else:
                if collector_id in self.trusted_collectors:
                    raise ReceiverError(
                        HTTPStatus.CONFLICT,
                        "attestation_session_required",
                        "trusted collectors must use a challenge-reserved session",
                    )
                session_id = secrets.token_hex(16)
            connection.execute(
                """
                INSERT INTO sessions (
                    session_id, client_session_id, collector_id,
                    protocol_version, schema_version, chain_algorithm,
                    chain_seed, chain_head, state, heartbeat_deadline_ms,
                    created_at_ms, updated_at_ms
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    session_id,
                    client_session_id,
                    collector_id,
                    protocol_version,
                    schema_version,
                    chain_algorithm,
                    chain_seed,
                    chain_seed,
                    "awaiting_attestation"
                    if collector_id in self.trusted_collectors
                    else "active",
                    now + self.heartbeat_interval_ms * 2,
                    now,
                    now,
                ),
            )
            row = connection.execute(
                "SELECT * FROM sessions WHERE session_id = ?", (session_id,)
            ).fetchone()
            assert row is not None
            response = self._session_response(row, False)
            response["heartbeat_interval_ms"] = self.heartbeat_interval_ms
            return HTTPStatus.CREATED, response

    @staticmethod
    def _validate_manifests(
        connection: sqlite3.Connection,
        session: sqlite3.Row,
        records: list[Any],
        now: int,
    ) -> None:
        """Reject signed-manifest rollback and conflicting version identities.

        The collector enforces a control-plane floor; this ledger is the
        server-side counterpart, so an endpoint replaying an older but still
        validly signed manifest is detected even when the floor is stale.
        """
        for record in records:
            if record.event != "trusted_manifest_loaded":
                continue
            details = record.document.get("details")
            if (
                not isinstance(details, dict)
                or details.get("manifest_format") != SIGNED_MANIFEST_FORMAT
            ):
                continue
            try:
                application = require_string(
                    details.get("application"), "details.application", 64
                )
                if MANIFEST_APPLICATION_RE.fullmatch(application) is None:
                    raise ProtocolError("details.application has an invalid format")
                sequence = require_integer(
                    details.get("sequence"), "details.sequence", 1
                )
                build_id = require_sha256(details.get("build_id"), "details.build_id")
                key_id = require_string(details.get("key_id"), "details.key_id", 16)
                if MANIFEST_KEY_ID_RE.fullmatch(key_id) is None:
                    raise ProtocolError("details.key_id has an invalid format")
            except ProtocolError as error:
                raise ReceiverError(
                    HTTPStatus.UNPROCESSABLE_ENTITY,
                    "manifest_identity_invalid",
                    str(error),
                ) from error

            if session["manifest_application"] is not None and (
                session["manifest_application"] != application
                or session["manifest_sequence"] != sequence
                or session["manifest_build_id"] != build_id
            ):
                raise ReceiverError(
                    HTTPStatus.CONFLICT,
                    "manifest_identity_conflict",
                    "the session already reported a different signed manifest",
                )
            version = connection.execute(
                """
                SELECT build_id FROM manifest_versions
                 WHERE application = ? AND sequence = ?
                """,
                (application, sequence),
            ).fetchone()
            if version is not None and not hmac.compare_digest(
                version["build_id"], build_id
            ):
                raise ReceiverError(
                    HTTPStatus.CONFLICT,
                    "manifest_identity_conflict",
                    "this manifest sequence was already accepted with a different build ID",
                    {"application": application, "sequence": sequence},
                )
            ledger = connection.execute(
                "SELECT * FROM manifest_ledger WHERE application = ?",
                (application,),
            ).fetchone()
            if ledger is not None and sequence < int(ledger["highest_sequence"]):
                raise ReceiverError(
                    HTTPStatus.CONFLICT,
                    "manifest_rollback",
                    "manifest sequence is below the highest accepted for this application",
                    {
                        "application": application,
                        "sequence": sequence,
                        "highest_sequence": int(ledger["highest_sequence"]),
                    },
                )

            if version is None:
                connection.execute(
                    """
                    INSERT INTO manifest_versions (
                        application, sequence, build_id,
                        first_session_id, first_seen_at_ms
                    ) VALUES (?, ?, ?, ?, ?)
                    """,
                    (application, sequence, build_id, session["session_id"], now),
                )
            if ledger is None or sequence > int(ledger["highest_sequence"]):
                connection.execute(
                    """
                    INSERT INTO manifest_ledger (
                        application, highest_sequence, build_id, key_id,
                        session_id, updated_at_ms
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(application) DO UPDATE SET
                        highest_sequence = excluded.highest_sequence,
                        build_id = excluded.build_id,
                        key_id = excluded.key_id,
                        session_id = excluded.session_id,
                        updated_at_ms = excluded.updated_at_ms
                    """,
                    (application, sequence, build_id, key_id, session["session_id"], now),
                )
            connection.execute(
                """
                UPDATE sessions
                   SET manifest_application = ?, manifest_sequence = ?,
                       manifest_build_id = ?
                 WHERE session_id = ?
                """,
                (application, sequence, build_id, session["session_id"]),
            )
            session = ReceiverStore._load_session(connection, session["session_id"])

    @staticmethod
    def _load_session(
        connection: sqlite3.Connection, session_id: str
    ) -> sqlite3.Row:
        if SESSION_ID_RE.fullmatch(session_id) is None:
            raise ReceiverError(
                HTTPStatus.NOT_FOUND, "session_not_found", "session does not exist"
            )
        row = connection.execute(
            "SELECT * FROM sessions WHERE session_id = ?", (session_id,)
        ).fetchone()
        if row is None:
            raise ReceiverError(
                HTTPStatus.NOT_FOUND, "session_not_found", "session does not exist"
            )
        return row

    def append_batch(
        self, session_id: str, request: dict[str, Any]
    ) -> tuple[int, dict[str, Any]]:
        try:
            batch_seq = require_integer(request.get("batch_seq"), "batch_seq", 1)
            first_event_seq = require_integer(
                request.get("first_event_seq"), "first_event_seq", 1
            )
            last_event_seq = require_integer(
                request.get("last_event_seq"), "last_event_seq", 1
            )
            previous_chain = require_sha256(
                request.get("previous_chain"), "previous_chain"
            )
            claimed_chain_head = require_sha256(
                request.get("chain_head"), "chain_head"
            )
            records = request.get("records")
            if not isinstance(records, list) or not records:
                raise ProtocolError("records must be a non-empty array")
            if len(records) > MAX_BATCH_RECORDS:
                raise ProtocolError("records exceeds the batch record limit")
        except ProtocolError as error:
            raise ReceiverError(
                HTTPStatus.BAD_REQUEST, "request_invalid", str(error)
            ) from error

        digest = payload_digest(request)
        payload = canonical_json(request)
        now = _now_ms()
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            session = self._load_session(connection, session_id)
            if session["state"] in SESSION_TERMINAL_STATES:
                raise ReceiverError(
                    HTTPStatus.CONFLICT,
                    "session_terminal",
                    "terminal sessions cannot accept additional batches",
                    {"state": session["state"]},
                )
            duplicate = connection.execute(
                "SELECT request_sha256 FROM batches WHERE session_id = ? AND batch_seq = ?",
                (session_id, batch_seq),
            ).fetchone()
            if duplicate is not None:
                if not hmac.compare_digest(duplicate["request_sha256"], digest):
                    raise ReceiverError(
                        HTTPStatus.CONFLICT,
                        "batch_idempotency_conflict",
                        "batch sequence was already accepted with different content",
                    )
                return HTTPStatus.OK, {
                    "accepted": True,
                    "duplicate": True,
                    "session_id": session_id,
                    "batch_seq": batch_seq,
                    "next_batch_seq": session["last_batch_seq"] + 1,
                    "next_event_seq": session["last_event_seq"] + 1,
                    "chain_head": session["chain_head"],
                }

            expected_batch = session["last_batch_seq"] + 1
            expected_event = session["last_event_seq"] + 1
            if batch_seq != expected_batch:
                raise ReceiverError(
                    HTTPStatus.CONFLICT,
                    "batch_sequence_gap",
                    "batch sequence is missing or reordered",
                    {"expected_batch_seq": expected_batch},
                )
            if first_event_seq != expected_event:
                raise ReceiverError(
                    HTTPStatus.CONFLICT,
                    "event_sequence_gap",
                    "event sequence is missing or reordered",
                    {"expected_event_seq": expected_event},
                )
            if not hmac.compare_digest(previous_chain, session["chain_head"]):
                raise ReceiverError(
                    HTTPStatus.CONFLICT,
                    "anchor_mismatch",
                    "batch does not continue from the remotely anchored chain head",
                    {"expected_chain_head": session["chain_head"]},
                )
            try:
                verified, computed_chain_head = verify_batch_records(
                    records, previous_chain, first_event_seq
                )
            except ProtocolError as error:
                raise ReceiverError(
                    HTTPStatus.UNPROCESSABLE_ENTITY,
                    "event_chain_invalid",
                    str(error),
                ) from error
            computed_last_event = verified[-1].sequence
            if computed_last_event != last_event_seq:
                raise ReceiverError(
                    HTTPStatus.BAD_REQUEST,
                    "last_event_seq_invalid",
                    "last_event_seq does not match the retained records",
                )
            if not hmac.compare_digest(computed_chain_head, claimed_chain_head):
                raise ReceiverError(
                    HTTPStatus.UNPROCESSABLE_ENTITY,
                    "chain_head_invalid",
                    "chain_head does not match the retained records",
                )

            self._validate_attestations(connection, session, verified, now)
            session = self._load_session(connection, session_id)
            self._validate_manifests(connection, session, verified, now)
            session = self._load_session(connection, session_id)
            self._require_one_manifest(session)
            CorrelationEngine.retain_and_correlate(
                connection, session, verified, now
            )

            connection.execute(
                """
                INSERT INTO batches (
                    session_id, batch_seq, request_sha256, first_event_seq,
                    last_event_seq, previous_chain, chain_head, record_count,
                    payload, received_at_ms
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    session_id,
                    batch_seq,
                    digest,
                    first_event_seq,
                    last_event_seq,
                    previous_chain,
                    claimed_chain_head,
                    len(verified),
                    payload,
                    now,
                ),
            )
            connection.execute(
                """
                UPDATE sessions
                   SET last_batch_seq = ?, last_event_seq = ?,
                       chain_head = ?, updated_at_ms = ?
                 WHERE session_id = ?
                """,
                (batch_seq, last_event_seq, claimed_chain_head, now, session_id),
            )
            return HTTPStatus.ACCEPTED, {
                "accepted": True,
                "duplicate": False,
                "session_id": session_id,
                "batch_seq": batch_seq,
                "next_batch_seq": batch_seq + 1,
                "next_event_seq": last_event_seq + 1,
                "chain_head": claimed_chain_head,
            }

    def append_heartbeat(
        self, session_id: str, request: dict[str, Any]
    ) -> tuple[int, dict[str, Any]]:
        try:
            heartbeat_seq = require_integer(
                request.get("heartbeat_seq"), "heartbeat_seq", 1
            )
            last_batch_seq = require_integer(
                request.get("last_batch_seq"), "last_batch_seq"
            )
            last_event_seq = require_integer(
                request.get("last_event_seq"), "last_event_seq"
            )
            chain_head = require_sha256(request.get("chain_head"), "chain_head")
        except ProtocolError as error:
            raise ReceiverError(
                HTTPStatus.BAD_REQUEST, "request_invalid", str(error)
            ) from error

        digest = payload_digest(request)
        now = _now_ms()
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            session = self._load_session(connection, session_id)
            self._expire_sessions(connection, now, session_id)
            session = self._load_session(connection, session_id)
            if session["state"] in SESSION_TERMINAL_STATES:
                raise ReceiverError(
                    HTTPStatus.CONFLICT,
                    "session_terminal",
                    "terminal sessions cannot accept heartbeats",
                    {"state": session["state"]},
                )
            if (
                session["collector_id"] in self.trusted_collectors
                and session["attestation_verified"] != 1
            ):
                raise ReceiverError(
                    HTTPStatus.CONFLICT,
                    "collector_attestation_required",
                    "a verified collector attestation must be anchored before heartbeat",
                )
            duplicate = connection.execute(
                """
                SELECT request_sha256 FROM heartbeats
                 WHERE session_id = ? AND heartbeat_seq = ?
                """,
                (session_id, heartbeat_seq),
            ).fetchone()
            if duplicate is not None:
                if not hmac.compare_digest(duplicate["request_sha256"], digest):
                    raise ReceiverError(
                        HTTPStatus.CONFLICT,
                        "heartbeat_idempotency_conflict",
                        "heartbeat sequence was already accepted with different content",
                    )
                return HTTPStatus.OK, {
                    "accepted": True,
                    "duplicate": True,
                    "heartbeat_seq": heartbeat_seq,
                }

            expected_heartbeat = session["last_heartbeat_seq"] + 1
            if heartbeat_seq != expected_heartbeat:
                raise ReceiverError(
                    HTTPStatus.CONFLICT,
                    "heartbeat_sequence_gap",
                    "heartbeat sequence is missing or reordered",
                    {"expected_heartbeat_seq": expected_heartbeat},
                )
            anchor_matches = (
                last_batch_seq == session["last_batch_seq"]
                and last_event_seq == session["last_event_seq"]
                and hmac.compare_digest(chain_head, session["chain_head"])
            )
            if not anchor_matches:
                raise ReceiverError(
                    HTTPStatus.CONFLICT,
                    "heartbeat_anchor_mismatch",
                    "heartbeat does not match the remotely anchored session state",
                    {
                        "expected_batch_seq": session["last_batch_seq"],
                        "expected_event_seq": session["last_event_seq"],
                        "expected_chain_head": session["chain_head"],
                    },
                )
            connection.execute(
                """
                INSERT INTO heartbeats (
                    session_id, heartbeat_seq, request_sha256,
                    last_batch_seq, last_event_seq, chain_head, received_at_ms
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    session_id,
                    heartbeat_seq,
                    digest,
                    last_batch_seq,
                    last_event_seq,
                    chain_head,
                    now,
                ),
            )
            connection.execute(
                """
                UPDATE sessions
                   SET last_heartbeat_seq = ?, updated_at_ms = ?,
                       state = 'active', heartbeat_deadline_ms = ?
                 WHERE session_id = ?
                """,
                (
                    heartbeat_seq,
                    now,
                    now + self.heartbeat_interval_ms * 2,
                    session_id,
                ),
            )
            return HTTPStatus.ACCEPTED, {
                "accepted": True,
                "duplicate": False,
                "heartbeat_seq": heartbeat_seq,
                "server_time_ms": now,
            }

    def session_status(self, session_id: str) -> dict[str, Any]:
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            self._expire_sessions(connection, _now_ms(), session_id)
            row = self._load_session(connection, session_id)
            return {
                "session_id": row["session_id"],
                "client_session_id": row["client_session_id"],
                "collector_id": row["collector_id"],
                "schema_version": row["schema_version"],
                "last_batch_seq": row["last_batch_seq"],
                "last_event_seq": row["last_event_seq"],
                "last_heartbeat_seq": row["last_heartbeat_seq"],
                "chain_head": row["chain_head"],
                "updated_at_ms": row["updated_at_ms"],
                "attestation_required": row["collector_id"] in self.trusted_collectors,
                "attestation_verified": bool(row["attestation_verified"]),
                "attestation_challenge_id": row["attestation_challenge_id"],
                "attested_manifest": json.loads(
                    row["attested_manifest_json"] or "null"
                ),
                "manifest_application": row["manifest_application"],
                "manifest_sequence": row["manifest_sequence"],
                "manifest_build_id": row["manifest_build_id"],
                "state": row["state"],
                "state_reason": row["state_reason"],
                "heartbeat_deadline_ms": row["heartbeat_deadline_ms"],
                "terminal_at_ms": row["terminal_at_ms"],
                "restart_count": row["restart_count"],
                "terminal_details": json.loads(row["terminal_details_json"]),
                "correlation_decisions": len(
                    CorrelationEngine.decisions(connection, session_id)
                ),
            }

    @staticmethod
    def _transition_terminal(
        connection: sqlite3.Connection,
        session: sqlite3.Row,
        state: str,
        reason: str,
        restart_count: int,
        now: int,
        details_json: str = "{}",
    ) -> bool:
        if session["state"] in SESSION_TERMINAL_STATES:
            if (
                session["state"] == state
                and session["state_reason"] == reason
                and int(session["restart_count"]) == restart_count
                and session["terminal_details_json"] == details_json
            ):
                return False
            raise ReceiverError(
                HTTPStatus.CONFLICT,
                "terminal_transition_conflict",
                "a terminal session cannot transition to another state",
                {"state": session["state"]},
            )
        connection.execute(
            """
            UPDATE sessions
               SET state = ?, state_reason = ?, terminal_at_ms = ?,
                   restart_count = ?, terminal_details_json = ?, updated_at_ms = ?
             WHERE session_id = ?
            """,
            (
                state,
                reason,
                now,
                restart_count,
                details_json,
                now,
                session["session_id"],
            ),
        )
        connection.execute(
            """
            INSERT INTO session_transitions (
                session_id, previous_state, next_state, reason,
                restart_count, details_json, created_at_ms
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                session["session_id"],
                session["state"],
                state,
                reason,
                restart_count,
                details_json,
                now,
            ),
        )
        return True

    def _expire_sessions(
        self,
        connection: sqlite3.Connection,
        now: int,
        session_id: str | None = None,
    ) -> int:
        query = (
            "SELECT * FROM sessions WHERE terminal_at_ms IS NULL "
            "AND heartbeat_deadline_ms > 0 AND heartbeat_deadline_ms < ?"
        )
        parameters: tuple[Any, ...] = (now,)
        if session_id is not None:
            query += " AND session_id = ?"
            parameters = (now, session_id)
        expired = connection.execute(query, parameters).fetchall()
        for session in expired:
            self._transition_terminal(
                connection,
                session,
                "heartbeat_timeout",
                "negotiated heartbeat deadline expired",
                int(session["restart_count"]),
                now,
            )
        return len(expired)

    def expire_sessions(self, now_ms: int | None = None) -> int:
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            return self._expire_sessions(
                connection, _now_ms() if now_ms is None else now_ms
            )

    def mark_session_terminal(
        self,
        session_id: str,
        request: dict[str, Any],
    ) -> tuple[int, dict[str, Any]]:
        try:
            state = require_string(request.get("state"), "state", 64)
            reason = require_string(request.get("reason"), "reason", 512)
            restart_count = require_integer(
                request.get("restart_count", 0),
                "restart_count",
                0,
                1_000_000,
            )
            processes = request.get("processes", {})
            if not isinstance(processes, dict) or len(processes) > 2:
                raise ProtocolError("processes must contain at most two roles")
            normalized_processes: dict[str, dict[str, Any]] = {}
            for role, identity in processes.items():
                if role not in {"collector", "shipper"} or not isinstance(
                    identity, dict
                ):
                    raise ProtocolError("process identity role is invalid")
                normalized_processes[role] = {
                    "pid": require_integer(
                        identity.get("pid"), "pid", 1, 0xFFFFFFFF
                    ),
                    "creation_time_ms": require_integer(
                        identity.get("creation_time_ms"),
                        "creation_time_ms",
                        0,
                        0x7FFFFFFFFFFFFFFF,
                    ),
                    "observed_sha256": require_sha256(
                        identity.get("observed_sha256"), "observed_sha256"
                    ),
                }
            details_json = canonical_json(
                {"processes": normalized_processes}
            ).decode("utf-8")
        except ProtocolError as error:
            raise ReceiverError(
                HTTPStatus.BAD_REQUEST, "request_invalid", str(error)
            ) from error
        if state not in SESSION_TERMINAL_STATES or state == "heartbeat_timeout":
            raise ReceiverError(
                HTTPStatus.BAD_REQUEST,
                "terminal_state_invalid",
                "state is not a client-reportable terminal state",
            )
        now = _now_ms()
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            session = self._load_session(connection, session_id)
            changed = self._transition_terminal(
                connection,
                session,
                state,
                reason,
                restart_count,
                now,
                details_json,
            )
        return (HTTPStatus.ACCEPTED if changed else HTTPStatus.OK), {
            "accepted": True,
            "duplicate": not changed,
            "session_id": session_id,
            "state": state,
            "terminal_at_ms": now if changed else session["terminal_at_ms"],
        }

    def install_rule(self, definition: dict[str, Any]) -> dict[str, Any]:
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            return CorrelationEngine.install_rule(connection, definition)

    def promote_rule(self, rule_id: str) -> dict[str, Any]:
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            return CorrelationEngine.promote_rule(connection, rule_id)

    def rollback_rule(self, rule_id: str, version: int) -> dict[str, Any]:
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            return CorrelationEngine.rollback_rule(connection, rule_id, version)

    def record_decision_feedback(
        self, decision_id: str, false_positive: bool
    ) -> None:
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            CorrelationEngine.record_feedback(
                connection, decision_id, false_positive
            )

    def rule_status(self, rule_id: str) -> dict[str, Any]:
        with self._connect() as connection:
            return CorrelationEngine.rule_status(connection, rule_id)

    def correlation_decisions(self, session_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            self._load_session(connection, session_id)
            return CorrelationEngine.decisions(connection, session_id)


class _ClientTooSlow(Exception):
    """A client did not deliver its request within the per-request deadline."""


def _abort_socket(holder: list[socket.socket]) -> None:
    """Unblock any thread waiting on the connection when its lifetime ends."""
    try:
        holder[0].shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


class ReceiverHttpServer(ThreadingHTTPServer):
    """Threaded receiver that bounds what any one client can hold.

    - TLS handshakes run in the connection's worker thread with a timeout,
      never inside accept(), so a client that stalls its handshake cannot
      stop the server from accepting other connections.
    - Every socket operation has a timeout, every request body has an overall
      deadline, and every connection has a maximum lifetime.
    - At most ``max_connections`` connections are served at once. Further
      connections are closed on the accept thread without blocking it.
    - Endpoint telemetry routes and operator routes (rules, decisions,
      feedback) use separate bearer credentials.
    """

    daemon_threads = True

    def __init__(
        self,
        address: tuple[str, int],
        store: ReceiverStore,
        bearer_token: str,
        *,
        operator_token: str | None = None,
        ssl_context: ssl.SSLContext | None = None,
        request_timeout: float = DEFAULT_REQUEST_TIMEOUT_SECONDS,
        connection_lifetime: float = DEFAULT_CONNECTION_LIFETIME_SECONDS,
        max_connections: int = DEFAULT_MAX_CONNECTIONS,
    ) -> None:
        if operator_token is not None and hmac.compare_digest(
            operator_token.encode(), bearer_token.encode()
        ):
            raise ValueError("the operator token must differ from the endpoint token")
        if request_timeout <= 0 or connection_lifetime <= 0 or max_connections < 1:
            raise ValueError("timeouts and the connection limit must be positive")
        self.store = store
        self.bearer_token = bearer_token
        self.operator_token = operator_token
        self.ssl_context = ssl_context
        self.request_timeout = request_timeout
        self.connection_lifetime = connection_lifetime
        self.max_connections = max_connections
        self._connection_slots = threading.BoundedSemaphore(max_connections)
        self._counter_lock = threading.Lock()
        self.rejected_connections = 0
        self.handshake_failures = 0
        super().__init__(address, ReceiverRequestHandler)

    def _count(self, name: str) -> None:
        with self._counter_lock:
            setattr(self, name, getattr(self, name) + 1)

    def server_bind(self) -> None:
        # HTTPServer.server_bind resolves the host with socket.getfqdn(), a
        # reverse DNS lookup that can block for many seconds (notably on
        # macOS runners) before the receiver accepts anything. The name is
        # only used for logging, so keep the literal address instead.
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = str(host)
        self.server_port = port

    def handle_error(self, request: Any, client_address: Any) -> None:
        # A client that disconnects, or whose connection reached its lifetime,
        # is routine for an Internet-facing receiver: log it without a trace.
        error = sys.exc_info()[1]
        if isinstance(error, (ConnectionError, TimeoutError)):
            sys.stderr.write(f"{client_address[0]} - connection ended: {error}\n")
            return
        super().handle_error(request, client_address)

    def service_actions(self) -> None:
        """Expire missed heartbeat deadlines on every server poll cycle.

        A failure here, such as ``database is locked`` after the busy timeout
        or a full disk, is logged and retried on the next poll. Letting it
        propagate would stop ``serve_forever`` and the receiver with it.
        """
        try:
            self.store.expire_sessions()
        except Exception as error:  # noqa: BLE001 - keep the server serving
            sys.stderr.write(
                f"heartbeat expiry failed; retrying on the next poll: {error!r}\n"
            )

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

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._connection_slots.release()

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
                    sys.stderr.write(
                        f"{client_address[0]} - TLS handshake failed: {error}\n"
                    )
                    return
                holder[0] = connection
            self.RequestHandlerClass(connection, client_address, self)
        finally:
            timer.cancel()
            if connection is not request:
                connection.close()


class ReceiverRequestHandler(BaseHTTPRequestHandler):
    server: ReceiverHttpServer
    protocol_version = "HTTP/1.1"

    def log_message(self, format_string: str, *args: Any) -> None:
        sys.stderr.write(
            "%s - - [%s] %s\n"
            % (self.address_string(), self.log_date_time_string(), format_string % args)
        )

    def _write_json(
        self,
        status: int,
        value: dict[str, Any],
        headers: dict[str, str] | None = None,
    ) -> None:
        body = canonical_json(value)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for name, header_value in (headers or {}).items():
            self.send_header(name, header_value)
        self._response_started = True
        self.end_headers()
        self.wfile.write(body)

    def _write_error(
        self, error: ReceiverError, headers: dict[str, str] | None = None
    ) -> None:
        self._write_json(
            error.status,
            {
                "error": {
                    "code": error.code,
                    "message": error.message,
                    "details": error.details,
                }
            },
            headers,
        )

    def _respond_to_failure(self, route: Callable[[], None]) -> None:
        """Run a route and map any failure it raises to an HTTP response.

        Without this, an exception that is not a ReceiverError would close the
        connection with no response, which the shipper retries as transient.
        Connection errors still propagate: there is no client to answer.
        """
        self._response_started = False
        try:
            route()
        except OSError:
            raise
        except sqlite3.Error as error:
            sys.stderr.write(
                f"{self.address_string()} - database error on {self.command} "
                f"{self.path}: {error!r}\n"
            )
            self._write_failure(
                ReceiverError(
                    HTTPStatus.SERVICE_UNAVAILABLE,
                    "storage_unavailable",
                    "the receiver database is temporarily unavailable",
                ),
                {"Retry-After": str(STORAGE_RETRY_AFTER_SECONDS)},
            )
        except (ValueError, RecursionError) as error:
            self._write_failure(
                ReceiverError(
                    HTTPStatus.BAD_REQUEST,
                    "request_invalid",
                    "request content cannot be processed",
                    {"reason": type(error).__name__},
                )
            )
        except Exception:  # noqa: BLE001 - answer the client, then log
            self.log_error(
                "unhandled error on %s %s:\n%s",
                self.command,
                self.path,
                traceback.format_exc(),
            )
            self.close_connection = True
            self._write_failure(
                ReceiverError(
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "the receiver could not process the request",
                )
            )

    def _write_failure(
        self, error: ReceiverError, headers: dict[str, str] | None = None
    ) -> None:
        if self._response_started:
            # Part of a response is already on the wire: a second one would
            # corrupt the stream, so end the connection instead.
            self.close_connection = True
            return
        self._write_error(error, headers)

    def _supplied_token_matches(self, token: str | None) -> bool:
        if token is None:
            return False
        supplied = self.headers.get("Authorization", "")
        return hmac.compare_digest(supplied.encode(), f"Bearer {token}".encode())

    def _require_authentication(self, operator: bool = False) -> bool:
        """Authorize the request for an endpoint route or an operator route.

        The endpoint token, which every shipper holds, never authorizes an
        operator route, and the operator token never authorizes telemetry.
        """
        required = self.server.operator_token if operator else self.server.bearer_token
        if self._supplied_token_matches(required):
            return True
        if operator and self.server.operator_token is None:
            status = HTTPStatus.FORBIDDEN
            code = "operator_access_disabled"
            message = "no operator credential is configured"
        elif operator and self._supplied_token_matches(self.server.bearer_token):
            status = HTTPStatus.FORBIDDEN
            code = "operator_credential_required"
            message = "this route requires the operator credential"
        else:
            status = HTTPStatus.UNAUTHORIZED
            code = "authentication_required"
            message = "invalid token"
        self._discard_unauthenticated_body()
        self._write_json(status, {"error": {"code": code, "message": message}})
        return False

    def _discard_unauthenticated_body(self) -> None:
        """Drain a small body so the client can read the error, else close."""
        self.close_connection = True
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return
        if 0 < length <= MAX_UNAUTHENTICATED_DRAIN_BYTES:
            try:
                self._read_body(length)
            except (_ClientTooSlow, OSError):
                pass

    def _read_body(self, length: int) -> bytes:
        """Read exactly ``length`` bytes within one request deadline.

        The socket timeout bounds each read; the deadline bounds the total, so
        a client cannot keep a worker busy by trickling bytes.
        """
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

    def _read_request(self) -> dict[str, Any]:
        content_type = self.headers.get_content_type()
        if content_type != "application/json":
            self.close_connection = True  # the body is left unread
            raise ReceiverError(
                HTTPStatus.UNSUPPORTED_MEDIA_TYPE,
                "content_type_invalid",
                "Content-Type must be application/json",
            )
        supplied_length = self.headers.get("Content-Length")
        if supplied_length is None:
            self.close_connection = True
            raise ReceiverError(
                HTTPStatus.LENGTH_REQUIRED,
                "content_length_required",
                "Content-Length is required",
            )
        try:
            length = int(supplied_length)
        except ValueError as error:
            self.close_connection = True
            raise ReceiverError(
                HTTPStatus.BAD_REQUEST, "content_length_invalid", "invalid Content-Length"
            ) from error
        if length < 0:
            self.close_connection = True
            raise ReceiverError(
                HTTPStatus.BAD_REQUEST, "content_length_invalid", "invalid Content-Length"
            )
        if length > MAX_REQUEST_BYTES:
            self.close_connection = True  # the body is left unread
            raise ReceiverError(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                "request_too_large",
                "request exceeds the configured limit",
            )
        try:
            body = self._read_body(length)
        except (_ClientTooSlow, OSError) as error:
            self.close_connection = True
            raise ReceiverError(
                HTTPStatus.REQUEST_TIMEOUT,
                "request_timeout",
                "request body was not received in time",
            ) from error
        try:
            value = json.loads(
                body.decode("utf-8"), parse_constant=_reject_json_constant
            )
        except (ValueError, RecursionError) as error:
            # ValueError covers UnicodeDecodeError, JSONDecodeError and the
            # NaN/Infinity rejection; RecursionError covers deep nesting.
            raise ReceiverError(
                HTTPStatus.BAD_REQUEST, "json_invalid", "request body is not valid JSON"
            ) from error
        if not isinstance(value, dict):
            raise ReceiverError(
                HTTPStatus.BAD_REQUEST, "json_invalid", "request body must be an object"
            )
        return value

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler contract
        self._respond_to_failure(self._handle_get)

    def do_POST(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler contract
        self._respond_to_failure(self._handle_post)

    def _handle_get(self) -> None:
        if self.path == "/healthz":
            self._write_json(HTTPStatus.OK, {"status": "ok"})
            return
        decisions_match = SESSION_DECISIONS_PATH.fullmatch(self.path)
        rule_match = RULE_PATH.fullmatch(self.path)
        operator = decisions_match is not None or rule_match is not None
        if not self._require_authentication(operator=operator):
            return
        if decisions_match is not None:
            try:
                self._write_json(
                    HTTPStatus.OK,
                    {
                        "decisions": self.server.store.correlation_decisions(
                            decisions_match.group(1)
                        )
                    },
                )
            except ReceiverError as error:
                self._write_error(error)
            return
        if rule_match is not None:
            try:
                self._write_json(
                    HTTPStatus.OK,
                    self.server.store.rule_status(rule_match.group(1)),
                )
            except CorrelationError as error:
                self._write_error(
                    ReceiverError(
                        HTTPStatus.NOT_FOUND,
                        "correlation_rule_not_found",
                        str(error),
                    )
                )
            return
        match = SESSION_PATH.fullmatch(self.path)
        if match is None:
            self._write_json(
                HTTPStatus.NOT_FOUND,
                {"error": {"code": "route_not_found", "message": "route not found"}},
            )
            return
        try:
            self._write_json(
                HTTPStatus.OK, self.server.store.session_status(match.group(1))
            )
        except ReceiverError as error:
            self._write_error(error)

    def _handle_post(self) -> None:
        operator = (
            self.path == "/v1/rules"
            or RULE_PROMOTE_PATH.fullmatch(self.path) is not None
            or RULE_ROLLBACK_PATH.fullmatch(self.path) is not None
            or DECISION_FEEDBACK_PATH.fullmatch(self.path) is not None
        )
        if not self._require_authentication(operator=operator):
            return
        try:
            request = self._read_request()
            if self.path == ATTESTATION_CHALLENGE_PATH:
                status, response = self.server.store.create_attestation_challenge(
                    request
                )
            elif self.path == "/v1/sessions":
                status, response = self.server.store.create_session(request)
            elif self.path == "/v1/rules":
                response = self.server.store.install_rule(request)
                status = HTTPStatus.CREATED
            else:
                batch_match = BATCH_PATH.fullmatch(self.path)
                heartbeat_match = HEARTBEAT_PATH.fullmatch(self.path)
                promote_match = RULE_PROMOTE_PATH.fullmatch(self.path)
                rollback_match = RULE_ROLLBACK_PATH.fullmatch(self.path)
                feedback_match = DECISION_FEEDBACK_PATH.fullmatch(self.path)
                terminal_match = SESSION_TERMINAL_PATH.fullmatch(self.path)
                if batch_match is not None:
                    status, response = self.server.store.append_batch(
                        batch_match.group(1), request
                    )
                elif heartbeat_match is not None:
                    status, response = self.server.store.append_heartbeat(
                        heartbeat_match.group(1), request
                    )
                elif terminal_match is not None:
                    status, response = self.server.store.mark_session_terminal(
                        terminal_match.group(1), request
                    )
                elif promote_match is not None:
                    response = self.server.store.promote_rule(
                        promote_match.group(1)
                    )
                    status = HTTPStatus.OK
                elif rollback_match is not None:
                    version = require_integer(
                        request.get("version"), "version", 1
                    )
                    response = self.server.store.rollback_rule(
                        rollback_match.group(1), version
                    )
                    status = HTTPStatus.OK
                elif feedback_match is not None:
                    false_positive = request.get("false_positive")
                    if not isinstance(false_positive, bool):
                        raise ProtocolError(
                            "false_positive must be a boolean"
                        )
                    self.server.store.record_decision_feedback(
                        feedback_match.group(1), false_positive
                    )
                    response = {"accepted": True}
                    status = HTTPStatus.ACCEPTED
                else:
                    raise ReceiverError(
                        HTTPStatus.NOT_FOUND, "route_not_found", "route not found"
                    )
            self._write_json(status, response)
        except ReceiverError as error:
            self._write_error(error)
        except (CorrelationError, ProtocolError) as error:
            self._write_error(
                ReceiverError(
                    HTTPStatus.CONFLICT,
                    "correlation_request_invalid",
                    str(error),
                )
            )


def _parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", default="receiver.sqlite3")
    parser.add_argument("--listen", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--cert", help="PEM server certificate chain")
    parser.add_argument("--key", help="PEM server private key")
    parser.add_argument("--client-ca", help="PEM CA used to require client certificates")
    parser.add_argument(
        "--token-env",
        default="AC_RECEIVER_TOKEN",
        help="environment variable holding the endpoint (shipper) bearer token",
    )
    parser.add_argument(
        "--operator-token-env",
        default="AC_RECEIVER_OPERATOR_TOKEN",
        help=(
            "environment variable holding the operator bearer token for rule, "
            "decision and feedback routes; those routes are disabled when unset"
        ),
    )
    parser.add_argument(
        "--request-timeout",
        type=float,
        default=DEFAULT_REQUEST_TIMEOUT_SECONDS,
        help="seconds allowed for a TLS handshake, a socket read, or a request body",
    )
    parser.add_argument(
        "--connection-lifetime",
        type=float,
        default=DEFAULT_CONNECTION_LIFETIME_SECONDS,
        help="seconds after which any connection is closed",
    )
    parser.add_argument(
        "--max-connections",
        type=int,
        default=DEFAULT_MAX_CONNECTIONS,
        help="connections served at once; further connections are closed",
    )
    parser.add_argument("--heartbeat-ms", type=int, default=15_000)
    parser.add_argument("--attestation-ttl-ms", type=int, default=300_000)
    parser.add_argument(
        "--trusted-collector",
        action="append",
        default=[],
        metavar="ID:FILE_SHA256:MAPPED_SHA256[:VERSION[:BUILD_SHA256]]",
        help="trusted collector identity and release version; may be repeated",
    )
    parser.add_argument(
        "--expected-manifest",
        action="append",
        default=[],
        metavar="ID:SEQUENCE:BUILD_ID[:MANIFEST_SHA256]",
        help=(
            "signed manifest that a trusted collector must attest: its lowest "
            "accepted sequence, its build ID and optionally its exact SHA-256; "
            "may be repeated"
        ),
    )
    parser.add_argument(
        "--allow-insecure-http",
        action="store_true",
        help="development only: serve plaintext HTTP",
    )
    return parser.parse_args()


def main() -> int:
    arguments = _parse_arguments()
    token = os.environ.get(arguments.token_env, "")
    if len(token) < 32:
        print(
            f"{arguments.token_env} must contain at least 32 characters",
            file=sys.stderr,
        )
        return 2
    operator_token = os.environ.get(arguments.operator_token_env) or None
    if operator_token is not None and len(operator_token) < 32:
        print(
            f"{arguments.operator_token_env} must contain at least 32 characters",
            file=sys.stderr,
        )
        return 2
    if operator_token is not None and hmac.compare_digest(
        operator_token.encode(), token.encode()
    ):
        print(
            f"{arguments.operator_token_env} must differ from {arguments.token_env}",
            file=sys.stderr,
        )
        return 2
    if not 0.5 <= arguments.request_timeout <= 300:
        print("--request-timeout must be between 0.5 and 300", file=sys.stderr)
        return 2
    if not arguments.request_timeout <= arguments.connection_lifetime <= 86_400:
        print(
            "--connection-lifetime must be between --request-timeout and 86400",
            file=sys.stderr,
        )
        return 2
    if not 1 <= arguments.max_connections <= 4096:
        print("--max-connections must be between 1 and 4096", file=sys.stderr)
        return 2
    if not 1_000 <= arguments.heartbeat_ms <= 3_600_000:
        print("--heartbeat-ms must be between 1000 and 3600000", file=sys.stderr)
        return 2
    if not 10_000 <= arguments.attestation_ttl_ms <= 3_600_000:
        print("--attestation-ttl-ms must be between 10000 and 3600000", file=sys.stderr)
        return 2
    if bool(arguments.cert) != bool(arguments.key):
        print("--cert and --key must be supplied together", file=sys.stderr)
        return 2
    if not arguments.allow_insecure_http and not arguments.cert:
        print("TLS is required; supply --cert and --key", file=sys.stderr)
        return 2

    trusted_collectors: dict[str, tuple[str, ...]] = {}
    try:
        for value in arguments.trusted_collector:
            parts = value.split(":")
            if len(parts) < 3 or len(parts) > 5:
                raise ValueError("expected 3 to 5 colon-separated fields")
            collector_id, file_digest, mapped_digest = parts[:3]
            collector_version = parts[3] if len(parts) >= 4 else "0.4.0"
            build_digest = parts[4] if len(parts) >= 5 else file_digest
            if not collector_id or collector_id in trusted_collectors:
                raise ValueError("collector ID is empty or duplicated")
            if (
                not collector_version
                or len(collector_version.encode("utf-8")) > 64
                or "\x00" in collector_version
            ):
                raise ValueError("collector version is empty or too long")
            trusted_collectors[collector_id] = (
                require_sha256(file_digest, "file SHA-256"),
                require_sha256(mapped_digest, "mapped SHA-256"),
                collector_version,
                require_sha256(build_digest, "build SHA-256"),
            )
    except (ValueError, ProtocolError) as error:
        print(f"invalid --trusted-collector: {error}", file=sys.stderr)
        return 2

    expected_manifests: dict[str, ExpectedManifest] = {}
    try:
        for value in arguments.expected_manifest:
            parts = value.split(":")
            if len(parts) < 3 or len(parts) > 4:
                raise ValueError("expected 3 or 4 colon-separated fields")
            collector_id, sequence, build_id = parts[:3]
            # Only trusted collectors attest: for any other ID the expectation
            # would never be checked.
            if collector_id not in trusted_collectors:
                raise ValueError("collector ID has no --trusted-collector")
            if collector_id in expected_manifests:
                raise ValueError("collector ID is duplicated")
            if not (sequence.isascii() and sequence.isdigit()):
                raise ValueError("sequence must be a decimal number")
            expected_manifests[collector_id] = ExpectedManifest(
                require_integer(int(sequence), "sequence", 1),
                require_sha256(build_id, "build ID"),
                require_sha256(parts[3], "manifest SHA-256")
                if len(parts) == 4
                else None,
            )
    except (ValueError, ProtocolError) as error:
        print(f"invalid --expected-manifest: {error}", file=sys.stderr)
        return 2

    store = ReceiverStore(
        arguments.database,
        arguments.heartbeat_ms,
        trusted_collectors,
        arguments.attestation_ttl_ms,
        expected_manifests,
    )
    context: ssl.SSLContext | None = None
    if arguments.cert:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(arguments.cert, arguments.key)
        if arguments.client_ca:
            context.verify_mode = ssl.CERT_REQUIRED
            context.load_verify_locations(arguments.client_ca)
    # The listening socket stays plain: each accepted connection completes its
    # TLS handshake in its own worker thread (see ReceiverHttpServer).
    server = ReceiverHttpServer(
        (arguments.listen, arguments.port),
        store,
        token,
        operator_token=operator_token,
        ssl_context=context,
        request_timeout=arguments.request_timeout,
        connection_lifetime=arguments.connection_lifetime,
        max_connections=arguments.max_connections,
    )

    scheme = "http" if arguments.allow_insecure_http and not arguments.cert else "https"
    print(
        f"receiver listening on {scheme}://{arguments.listen}:{server.server_port}",
        flush=True,
    )
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
