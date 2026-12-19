#!/usr/bin/env python3
"""Signed application-manifest tooling and format contract tests."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
import re
import os
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "manifest_tool.py"
sys.path.insert(0, str(ROOT / "tools"))

from manifest_tool import (  # noqa: E402
    ManifestEntry,
    ManifestError,
    PublisherEntry,
    SIGNATURE_CONTEXT,
    ed25519_public_key,
    ed25519_sign,
    ed25519_verify,
    encode_subject,
    key_id,
    parse_and_verify,
    parse_entry_line,
    render_body,
    sign_manifest,
)


SEED_A = bytes(range(32))
SEED_B = bytes(range(32, 64))
NOW = 1_800_000_000
ENTRIES = [
    ManifestEntry("module", "11" * 32, "game.exe"),
    ManifestEntry("module", "22" * 32, "client.dll"),
    ManifestEntry("driver", "33" * 32, "AcTelemetry.sys"),
]
ATTRIBUTE_ENTRIES = [
    ManifestEntry("module", "11" * 32, "game.exe", 1048576, "game.exe"),
    ManifestEntry("module", "22" * 32, "client.dll", 4096, "bin/x64/client.dll"),
    ManifestEntry("driver", "33" * 32, "AcTelemetry.sys"),
    ManifestEntry("module", "44" * 32, "plugin.dll", None, "plugins/plugin.dll"),
]
ENTRY_CASES = ROOT / "tests" / "fixtures" / "manifest_entry_cases.txt"


def make_manifest(seed: bytes = SEED_A, sequence: int = 7) -> bytes:
    body = render_body("game", "ab" * 32, sequence, 1_700_000_000, 1_900_000_000, ENTRIES)
    return sign_manifest(body, seed)


class Ed25519Tests(unittest.TestCase):
    VECTORS = (
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
    )

    def test_rfc8032_vectors(self) -> None:
        for seed, public_key, message, signature in self.VECTORS:
            seed_bytes = bytes.fromhex(seed)
            self.assertEqual(ed25519_public_key(seed_bytes).hex(), public_key)
            self.assertEqual(ed25519_sign(seed_bytes, bytes.fromhex(message)).hex(), signature)
            self.assertTrue(
                ed25519_verify(
                    bytes.fromhex(public_key),
                    bytes.fromhex(message),
                    bytes.fromhex(signature),
                )
            )

    def test_non_canonical_scalar_is_rejected(self) -> None:
        _, public_key, message, signature = self.VECTORS[0]
        raw = bytearray(bytes.fromhex(signature))
        order = 2**252 + 27742317777372353535851937790883648493
        s = int.from_bytes(raw[32:], "little") + order
        raw[32:] = s.to_bytes(32, "little")
        self.assertFalse(ed25519_verify(bytes.fromhex(public_key), b"", bytes(raw)))


class ManifestFormatTests(unittest.TestCase):
    def test_signature_matches_collector_fixture(self) -> None:
        # tests/test_portable.c embeds this exact document; Ed25519 is deterministic.
        manifest = make_manifest()
        self.assertTrue(manifest.endswith(
            b"signature ed25519 56475aa75463474c c4be9ee75ab389b6c6469d503f82c1e"
            b"7e014b7d9d9329d2f570680d891a7d1b3863fde2f6265d87b4aa2f8740603e0439"
            b"39b4785d8dcf3ec39387899bd40f30e\n"
        ))
        self.assertEqual(key_id(ed25519_public_key(SEED_A)), "56475aa75463474c")

    def test_valid_manifest_round_trip(self) -> None:
        result = parse_and_verify(
            make_manifest(), [ed25519_public_key(SEED_A)], now=NOW, minimum_sequence=7
        )
        self.assertEqual(result.application, "game")
        self.assertEqual(result.sequence, 7)
        self.assertEqual(result.entries, tuple(ENTRIES))

    def test_rotation_accepts_any_trusted_key(self) -> None:
        keys = [ed25519_public_key(SEED_A), ed25519_public_key(SEED_B)]
        result = parse_and_verify(make_manifest(SEED_B, 8), keys, now=NOW)
        self.assertEqual(result.key_id, key_id(keys[1]))
        with self.assertRaises(ManifestError) as captured:
            parse_and_verify(make_manifest(SEED_B, 8), keys[:1], now=NOW)
        self.assertEqual(captured.exception.code, "unknown_key")

    def test_rejection_codes(self) -> None:
        key = [ed25519_public_key(SEED_A)]
        manifest = make_manifest()
        tampered = manifest.replace(b"client.dll", b"client.dlx")
        cases = {
            "bad_signature": (tampered, NOW, 0),
            "not_yet_valid": (manifest, 1_699_999_999, 0),
            "expired": (manifest, 1_900_000_000, 0),
            "rollback": (manifest, NOW, 8),
            "malformed": (manifest.replace(b"\n", b"\r\n"), NOW, 0),
        }
        for code, (document, now, minimum) in cases.items():
            with self.subTest(code=code):
                with self.assertRaises(ManifestError) as captured:
                    parse_and_verify(document, key, now=now, minimum_sequence=minimum)
                self.assertEqual(captured.exception.code, code)

    def test_signed_non_canonical_body_is_rejected(self) -> None:
        body = make_manifest().split(b"signature ")[0].replace(b"sequence 7", b"sequence 07")
        signature = ed25519_sign(SEED_A, SIGNATURE_CONTEXT + body)
        document = body + (
            f"signature ed25519 {key_id(ed25519_public_key(SEED_A))} {signature.hex()}\n"
        ).encode()
        with self.assertRaises(ManifestError) as captured:
            parse_and_verify(document, [ed25519_public_key(SEED_A)], now=NOW)
        self.assertEqual(captured.exception.code, "malformed")

    def test_case_insensitive_duplicate_cannot_be_signed(self) -> None:
        entries = [ENTRIES[0], ManifestEntry("module", "44" * 32, "GAME.EXE")]
        with self.assertRaises(ManifestError):
            render_body("game", "ab" * 32, 1, 0, 1, entries)

    def test_attribute_fixtures_match_collector(self) -> None:
        # tests/test_portable.c (g_manifest_v2_attributes) and tests/test_core.c
        # (g_signed_manifest_attributes) embed these exact documents.
        portable = sign_manifest(
            render_body("game", "ab" * 32, 9, 1_700_000_000, 1_900_000_000, ATTRIBUTE_ENTRIES),
            SEED_A,
        )
        self.assertIn(
            b"module " + b"22" * 32 + b" client.dll size=4096 path=bin/x64/client.dll\n",
            portable,
        )
        self.assertTrue(portable.endswith(
            b"signature ed25519 56475aa75463474c 02f4f9e70a92e415ae7ba4deb7e7df3"
            b"795471f6d3697b0218190d0a01ab489a4a3f9b222c45cf451b08c005ad3aea8bca"
            b"5458b6af6915f742a43884d01e2f80c\n"
        ))
        result = parse_and_verify(portable, [ed25519_public_key(SEED_A)], now=NOW)
        self.assertEqual(result.entries, tuple(ATTRIBUTE_ENTRIES))

        core = sign_manifest(
            render_body(
                "test-app",
                "cd" * 32,
                5,
                1_700_000_000,
                1_900_000_000,
                [
                    ManifestEntry("module", "00" * 32, "test.dll", 100, "bin/test.dll"),
                    ManifestEntry("driver", "ff" * 32, "test.sys", 4096),
                ],
            ),
            SEED_A,
        )
        self.assertTrue(core.endswith(
            b"signature ed25519 56475aa75463474c 295afa0762bf23b3e5eac06d1901a29"
            b"e07fc802fbd33b7d9bba82973ef0b0423e77ab822376747a3f0fc3ed970eff840"
            b"8b57ac4ed2ed2723f4ad44aba056b707\n"
        ))

    def test_entry_grammar_cases(self) -> None:
        # The same table runs through ac_manifest_envelope_parse_entry in
        # tests/test_portable.c; accepted lines must re-render identically.
        key = [ed25519_public_key(SEED_A)]
        cases = [
            line.split("\t", 1)
            for line in ENTRY_CASES.read_text(encoding="utf-8").split("\n")
            if line and not line.startswith("#")
        ]
        self.assertGreaterEqual(sum(verdict == "accept" for verdict, _ in cases), 10)
        self.assertGreaterEqual(sum(verdict == "reject" for verdict, _ in cases), 20)
        header = (
            "ac-manifest-v2\napplication game\nbuild-id " + "ab" * 32 + "\n"
            "sequence 1\nnot-before 0\nnot-after 1900000000\n"
        )
        for verdict, line in cases:
            with self.subTest(line=line):
                document = sign_manifest((header + line + "\n").encode("utf-8"), SEED_A)
                if verdict == "accept":
                    self.assertEqual(parse_entry_line(line).render(), line)
                    result = parse_and_verify(document, key, now=NOW)
                    self.assertEqual(result.entries[0].render(), line)
                else:
                    self.assertEqual(verdict, "reject")
                    with self.assertRaises(ManifestError) as captured:
                        parse_and_verify(document, key, now=NOW)
                    self.assertEqual(captured.exception.code, "malformed")

    def test_publisher_fixture_matches_collector(self) -> None:
        # tests/test_core.c (g_signed_manifest_publishers) embeds this document.
        entries = [
            ManifestEntry("module", "00" * 32, "test.dll"),
            PublisherEntry("sha256:" + "5a" * 32, "vendor_*.dll"),
            PublisherEntry(encode_subject("Acme Software Ltd."), "acme?.dll"),
        ]
        document = sign_manifest(
            render_body("test-app", "cd" * 32, 6, 1_700_000_000, 1_900_000_000, entries),
            SEED_A,
        )
        self.assertIn(b"\npublisher subject:Acme%20Software%20Ltd. acme?.dll\n", document)
        self.assertTrue(document.endswith(
            b"signature ed25519 56475aa75463474c 3eeae237fd99ba43e47836f041e65c7"
            b"3651db0f8fd21b4be5d2ac726c63aae080c7921002a609893da4b9b18db8a530f"
            b"85d47fe8b964f29c084db3ecb6cba802\n"
        ))
        result = parse_and_verify(document, [ed25519_public_key(SEED_A)], now=NOW)
        self.assertEqual(result.entries, tuple(entries))
        self.assertEqual(result.summary()["entries"], 3)

    def test_publisher_entries(self) -> None:
        self.assertEqual(encode_subject("100% Acme, Inc."), "subject:100%25%20Acme,%20Inc.")
        thumbprint = "sha256:" + "ab" * 32
        valid = [
            PublisherEntry(thumbprint, "*.dll"),
            PublisherEntry(thumbprint, "vendor_*.dll"),
            PublisherEntry(encode_subject("Acme"), "*.dll"),
        ]
        render_body("game", "ab" * 32, 1, 0, 1, [ENTRIES[0], *valid])
        invalid = [
            PublisherEntry("sha256:" + "AB" * 32, "*.dll"),
            PublisherEntry("sha1:" + "ab" * 20, "*.dll"),
            PublisherEntry("subject:", "*.dll"),
            PublisherEntry("subject:Acme Inc.", "*.dll"),
            PublisherEntry("subject:Acme%41", "*.dll"),
            PublisherEntry("subject:" + "x" * 256, "*.dll"),
            PublisherEntry(thumbprint, "bin/*.dll"),
            PublisherEntry(thumbprint, ""),
        ]
        for entry in invalid:
            with self.subTest(entry=entry), self.assertRaises(ManifestError):
                render_body("game", "ab" * 32, 1, 0, 1, [ENTRIES[0], entry])
        # One entry per signer and pattern; patterns compare case-insensitively.
        for duplicate in (
            [valid[0], PublisherEntry(thumbprint, "*.DLL")],
            [valid[2], PublisherEntry(encode_subject("Acme"), "*.dll")],
        ):
            with self.subTest(duplicate=duplicate), self.assertRaises(ManifestError):
                render_body("game", "ab" * 32, 1, 0, 1, duplicate)
        # Different signers may share a pattern.
        render_body("game", "ab" * 32, 1, 0, 1, [valid[0], valid[2]])
        with self.assertRaises(ManifestError):
            parse_entry_line("publisher " + thumbprint)

    def test_invalid_attributes_cannot_be_signed(self) -> None:
        for entry in (
            ManifestEntry("module", "11" * 32, "game.exe", -1),
            ManifestEntry("module", "11" * 32, "game.exe", 2**63),
            ManifestEntry("module", "11" * 32, "game.exe", True),
            ManifestEntry("module", "11" * 32, "game.exe", None, "../game.exe"),
            ManifestEntry("module", "11" * 32, "game.exe", None, "C:/game.exe"),
            ManifestEntry("module", "11" * 32, "game.exe", None, "/game.exe"),
            ManifestEntry("module", "11" * 32, "game.exe", None, "bin/Game.exe"),
            ManifestEntry("module", "11" * 32, "game.exe", None, "my dir/game.exe"),
        ):
            with self.subTest(entry=entry), self.assertRaises(ManifestError):
                render_body("game", "ab" * 32, 1, 0, 1, [entry])

    def test_path_components_cannot_be_signed(self) -> None:
        for name in ("..\\game.exe", "dir/game.exe", "C:game.exe", "game .exe"):
            with self.subTest(name=name), self.assertRaises(ManifestError):
                render_body("game", "ab" * 32, 1, 0, 1, [ManifestEntry("module", "11" * 32, name)])


class ManifestCommandLineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.directory = Path(self.temporary.name)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def run_tool(self, *arguments: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(TOOL), *arguments],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )

    def test_keygen_sign_verify(self) -> None:
        private_key = self.directory / "signing.key"
        public_key = self.directory / "signing.pub"
        entries = self.directory / "entries.txt"
        manifest = self.directory / "manifest.txt"
        entries.write_text(
            "ac-manifest-v1\n# release 42\nmodule " + "AA" * 32 + " game.exe\n",
            encoding="utf-8",
        )

        created = self.run_tool(
            "keygen", "--private-key", str(private_key), "--public-key", str(public_key)
        )
        self.assertEqual(created.returncode, 0, created.stderr)
        if sys.platform != "win32":
            self.assertEqual(private_key.stat().st_mode & 0o777, 0o600)
        again = self.run_tool(
            "keygen", "--private-key", str(private_key), "--public-key", str(public_key)
        )
        self.assertNotEqual(again.returncode, 0)

        signed = self.run_tool(
            "sign",
            "--private-key", str(private_key),
            "--entries", str(entries),
            "--application", "game",
            "--build-id", "cd" * 32,
            "--sequence", "42",
            "--not-before", "1700000000",
            "--not-after", "4000000000",
            "--output", str(manifest),
        )
        self.assertEqual(signed.returncode, 0, signed.stderr)
        self.assertIn(b"module " + b"aa" * 32 + b" game.exe\n", manifest.read_bytes())

        verified = self.run_tool(
            "verify",
            "--manifest", str(manifest),
            "--public-key", str(public_key),
            "--min-sequence", "42",
        )
        self.assertEqual(verified.returncode, 0, verified.stderr)
        summary = json.loads(verified.stdout)
        self.assertEqual(summary["sequence"], 42)
        self.assertEqual(summary["entries"], 1)
        self.assertEqual(summary["key_id"], json.loads(created.stdout)["key_id"])

        rollback = self.run_tool(
            "verify",
            "--manifest", str(manifest),
            "--public-key", str(public_key),
            "--min-sequence", "43",
        )
        self.assertEqual(rollback.returncode, 1)
        self.assertEqual(json.loads(rollback.stderr)["error"], "rollback")

    def sign_with_root(self, entries_text: str, *extra: str) -> subprocess.CompletedProcess[str]:
        private_key = self.directory / "root.key"
        if not private_key.exists():
            private_key.write_text(SEED_A.hex() + "\n", encoding="ascii")
        entries = self.directory / "root-entries.txt"
        entries.write_text(entries_text, encoding="utf-8")
        return self.run_tool(
            "sign",
            "--private-key", str(private_key),
            "--entries", str(entries),
            "--application", "game",
            "--build-id", "cd" * 32,
            "--sequence", "3",
            "--not-before", "1700000000",
            "--not-after", "4000000000",
            "--output", str(self.directory / "root-manifest.txt"),
            *extra,
        )

    def test_sign_with_root_and_size(self) -> None:
        application = self.directory / "app"
        (application / "bin" / "x64").mkdir(parents=True)
        game = b"MZ game"
        client = b"MZ client library"
        (application / "Game.exe").write_bytes(game)
        (application / "bin" / "x64" / "client.dll").write_bytes(client)
        game_digest = hashlib.sha256(game).hexdigest()
        client_digest = hashlib.sha256(client).hexdigest()
        entries = (
            f"module {game_digest} game.exe\n"
            f"module {client_digest} client.dll\n"
            f"driver {'33' * 32} AcTelemetry.sys size=4096\n"
        )

        signed = self.sign_with_root(entries, "--root", str(application), "--with-size")
        self.assertEqual(signed.returncode, 0, signed.stderr)
        self.assertEqual(json.loads(signed.stdout)["unresolved"], ["AcTelemetry.sys"])
        document = (self.directory / "root-manifest.txt").read_bytes()
        self.assertIn(
            f"module {game_digest} game.exe size={len(game)} path=game.exe\n".encode(), document
        )
        self.assertIn(
            f"module {client_digest} client.dll size={len(client)} "
            f"path=bin/x64/client.dll\n".encode(),
            document,
        )
        self.assertIn(f"driver {'33' * 32} AcTelemetry.sys size=4096\n".encode(), document)
        parse_and_verify(document, [ed25519_public_key(SEED_A)], now=NOW)

        # --root alone adds paths but no sizes.
        signed = self.sign_with_root(entries, "--root", str(application))
        self.assertEqual(signed.returncode, 0, signed.stderr)
        self.assertIn(
            f"module {game_digest} game.exe path=game.exe\n".encode(),
            (self.directory / "root-manifest.txt").read_bytes(),
        )

        # Without --root the output is byte-identical to the plain v2 form.
        signed = self.sign_with_root(f"module {game_digest} game.exe\n")
        self.assertEqual(signed.returncode, 0, signed.stderr)
        self.assertNotIn("unresolved", json.loads(signed.stdout))
        self.assertIn(
            f"module {game_digest} game.exe\nsignature ".encode(),
            (self.directory / "root-manifest.txt").read_bytes(),
        )

    def test_sign_publisher_entries(self) -> None:
        application = self.directory / "app"
        application.mkdir()
        (application / "game.exe").write_bytes(b"MZ game")
        game_digest = hashlib.sha256(b"MZ game").hexdigest()
        entries = (
            f"module {game_digest} game.exe\n"
            f"publisher   SHA256:{'AB' * 32}   vendor_*.dll\n"
            "publisher subject:Acme%20Software acme?.dll\n"
        )
        signed = self.sign_with_root(entries, "--root", str(application))
        self.assertEqual(signed.returncode, 0, signed.stderr)
        self.assertEqual(json.loads(signed.stdout)["unresolved"], [])
        document = (self.directory / "root-manifest.txt").read_bytes()
        self.assertIn(
            f"module {game_digest} game.exe path=game.exe\n"
            f"publisher sha256:{'ab' * 32} vendor_*.dll\n"
            "publisher subject:Acme%20Software acme?.dll\nsignature ".encode(),
            document,
        )
        parse_and_verify(document, [ed25519_public_key(SEED_A)], now=NOW)

        unencoded = self.sign_with_root(
            f"module {game_digest} game.exe\npublisher subject:Acme Software acme?.dll\n"
        )
        self.assertEqual(unencoded.returncode, 1)
        self.assertEqual(json.loads(unencoded.stderr)["error"], "malformed")

    def test_sign_with_root_rejects_inconsistent_files(self) -> None:
        application = self.directory / "app"
        (application / "a").mkdir(parents=True)
        (application / "b").mkdir()
        (application / "a" / "dup.dll").write_bytes(b"one")
        (application / "b" / "dup.dll").write_bytes(b"two")
        (application / "stale.dll").write_bytes(b"new build")
        stale_digest = hashlib.sha256(b"old build").hexdigest()
        cases = {
            "ambiguous": f"module {'11' * 32} dup.dll\n",
            "digest": f"module {stale_digest} stale.dll\n",
            "size": f"module {hashlib.sha256(b'new build').hexdigest()} stale.dll size=1\n",
            "path": f"module {hashlib.sha256(b'new build').hexdigest()} stale.dll "
                    "path=bin/stale.dll\n",
        }
        for name, entries in cases.items():
            with self.subTest(case=name):
                signed = self.sign_with_root(entries, "--root", str(application), "--with-size")
                self.assertEqual(signed.returncode, 1, signed.stderr)
                self.assertEqual(json.loads(signed.stderr)["error"], "entry_resolution")

        unrooted = self.sign_with_root(f"module {'11' * 32} game.exe\n", "--with-size")
        self.assertEqual(unrooted.returncode, 2)
        self.assertIn("--with-size requires --root", unrooted.stderr)

    def test_show_manifest(self) -> None:
        """
        Tests cover a valid manifest, a tampered one (show still prints, with --trusted-key it reports the failure and exits non-zero) and --json.
        """
        private_key = self.directory / "signing.key"
        public_key = self.directory / "signing.pub"
        entries = self.directory / "entries.txt"
        manifest = self.directory / "manifest.txt"
        entries.write_text(
            "ac-manifest-v1\n# release 42\nmodule " + "AA" * 32 + " game.exe\n",
            encoding="utf-8",
        )

        created = self.run_tool(
            "keygen", "--private-key", str(private_key), "--public-key", str(public_key)
        )
        self.assertEqual(created.returncode, 0, created.stderr)
        if sys.platform != "win32":
            self.assertEqual(private_key.stat().st_mode & 0o777, 0o600)
        again = self.run_tool(
            "keygen", "--private-key", str(private_key), "--public-key", str(public_key)
        )
        self.assertNotEqual(again.returncode, 0)

        signed = self.run_tool(
            "sign",
            "--private-key", str(private_key),
            "--entries", str(entries),
            "--application", "game",
            "--build-id", "cd" * 32,
            "--sequence", "42",
            "--not-before", "1700000000",
            "--not-after", "4000000000",
            "--output", str(manifest),
        )
        self.assertEqual(signed.returncode, 0, signed.stderr)
        self.assertIn(b"module " + b"aa" * 32 + b" game.exe\n", manifest.read_bytes())

        show = self.run_tool(
            "show", str(manifest)
        )
        self.assertEqual(show.returncode, 0, show.stderr)
        self.assertIn("module " + "aa" * 32 + " game.exe\n", show.stdout)
        self.assertIn("Signature not verified\n", show.stdout)

        show_json = self.run_tool(
            "show", str(manifest), "--json"
        )
        self.assertEqual(show_json.returncode, 0, show_json.stderr)
        self.assertIn("Signature not verified\n", show_json.stdout)
        json_output = show_json.stdout.rsplit("\n", 2)[0]
        summary = json.loads(json_output)
        self.assertEqual(summary["sequence"], 42)
        self.assertEqual(len(summary["entries"]), 1)
        self.assertEqual(summary["entries"][0]["kind"], "module")
        self.assertEqual(summary["entries"][0]["sha256"], "aa" * 32)
        self.assertEqual(summary["entries"][0]["file_name"], "game.exe")
        self.assertEqual(summary["key_id"], json.loads(created.stdout)["key_id"])

        show_and_verify = self.run_tool(
            "show", str(manifest), "--trusted-key", public_key.read_bytes().decode("utf-8").strip('\n')
        )
        self.assertEqual(show_and_verify.returncode, 0, show_and_verify.stderr)
        self.assertIn("module " + "aa" * 32 + " game.exe\n", show_and_verify.stdout)
        self.assertIn("Signature verified\n", show_and_verify.stdout)

        # Tamper the signature
        tampered_key = hashlib.sha512(os.urandom(32)).hexdigest()

        manifest_data = manifest.read_bytes().decode('utf-8')
        manifest_data = re.sub(r'[a-f0-9]{128}', f"{tampered_key}", manifest_data)
        manifest.write_text(
            manifest_data,
            encoding="utf-8",
        )

        show = self.run_tool(
            "show", str(manifest)
        )
        self.assertEqual(show.returncode, 0, show.stderr)
        self.assertIn("module " + "aa" * 32 + " game.exe\n", show.stdout)
        self.assertIn("Signature not verified\n", show.stdout)

        show_and_verify = self.run_tool(
            "show", str(manifest), "--trusted-key", public_key.read_bytes().decode("utf-8").strip('\n')
        )
        self.assertEqual(show_and_verify.returncode, 1, show_and_verify.stderr)



if __name__ == "__main__":
    unittest.main()
