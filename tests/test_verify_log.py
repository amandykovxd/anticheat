#!/usr/bin/env python3
"""Tests for the offline JSON Lines integrity verifier."""

from __future__ import annotations

import hashlib
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import verify_log  # noqa: E402


SEED = hashlib.sha256(b"verify-log-tests").digest()


def chained(bodies: list[str], seed: bytes = SEED) -> bytes:
    chain = seed
    lines = []
    for body in bodies:
        encoded = body.encode("utf-8")
        chain = hashlib.sha256(chain + encoded).digest()
        lines.append(encoded + verify_log.CHAIN_MARKER + chain.hex().encode() + b'"}')
    return b"\n".join(lines) + b"\n"


def opened(extra: str = "") -> str:
    return (
        '{"seq":1,"severity":"info","event":"log_segment_opened",'
        f'"details":{{"chain_seed":"{SEED.hex()}"}}{extra}'
    )


class VerifyLogTests(unittest.TestCase):
    def verify(self, blob: bytes) -> verify_log.Report:
        return verify_log.verify_streams([("log", blob)])

    def test_self_test_passes(self) -> None:
        self.assertEqual(verify_log._self_test(), 0)

    def test_clean_log_is_accepted(self) -> None:
        report = self.verify(
            chained([opened(), '{"seq":2,"severity":"high","event":"x"'])
        )
        self.assertTrue(report.ok, report.problems)
        self.assertEqual(report.segments, 1)

    def test_non_object_record_is_reported_not_raised(self) -> None:
        blob = chained([opened()]) + b'[1],"chain":"' + b"0" * 64 + b'"}\n'
        report = self.verify(blob)
        self.assertFalse(report.ok)

    def test_non_object_details_is_reported_not_raised(self) -> None:
        body = '{"seq":1,"severity":"info","event":"log_segment_opened","details":null'
        report = self.verify(chained([body]))
        self.assertFalse(report.ok)
        self.assertEqual(report.segments, 0)

    def test_non_string_event_and_severity_are_counted_as_invalid(self) -> None:
        report = self.verify(
            chained([opened(), '{"seq":2,"severity":[1],"event":{"a":1}'])
        )
        self.assertTrue(report.ok, report.problems)
        self.assertEqual(report.events.get("<invalid>"), 1)
        self.assertEqual(report.severities.get("<invalid>"), 1)

    def test_boolean_sequence_is_rejected(self) -> None:
        report = self.verify(
            chained([opened(), '{"seq":true,"severity":"info","event":"x"'])
        )
        self.assertFalse(report.ok)

    def test_non_canonical_chain_digest_is_malformed(self) -> None:
        good = chained([opened()]).rstrip(b"\n")
        digest = good[-66:-2]
        for bad in (digest.upper(), b"0x" + digest[2:], b"_" + digest[1:]):
            with self.subTest(digest=bad):
                report = self.verify(good[:-66] + bad + b'"}\n')
                self.assertTrue(
                    any("lowercase hexadecimal" in p for p in report.problems),
                    report.problems,
                )


if __name__ == "__main__":
    unittest.main()
