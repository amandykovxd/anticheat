---
layout: default
title: Deployment Manifest
---

# Deployment manifest

The deployment manifest lists the exact module and driver file names and
SHA-256 values the collector accepts for the protected application.
Production deployments sign it offline as `ac-manifest-v2`.

## Generate and sign

```bash
python3 tools/manifest_tool.py keygen \
  --private-key release-2026.key --public-key release-2026.pub
python3 tools/manifest_tool.py sign \
  --private-key release-2026.key \
  --entries entries.txt \
  --application game \
  --build-id <64-hex-build-id> \
  --sequence 42 \
  --not-after <unix-seconds> \
  --output manifest.txt
```

`entries.txt` uses the line-oriented entry syntax; the signed document adds
an identity header and an Ed25519 trailer:

```text
ac-manifest-v2
application game
build-id <64-hex-build-id>
sequence 42
not-before 1791417600
not-after 1794096000
module <64-hex-sha256> game.exe
module <64-hex-sha256> client.dll
driver <64-hex-sha256> AcTelemetry.sys
signature ed25519 <16-hex-key-id> <128-hex-signature>
```

## Size and path constraints

An entry may also pin the exact file size and the file's location, so an
authentic file loaded from another directory or a same-named file of another
size is reported:

```text
module <64-hex-sha256> game.exe size=1048576 path=game.exe
module <64-hex-sha256> client.dll size=4096 path=bin/x64/client.dll
```

The entry grammar is

```text
entry  = kind SP sha256 SP name [SP "size=" size] [SP "path=" path] LF
kind   = "module" / "driver"
sha256 = 64 lowercase hex digits
size   = canonical decimal, 0 to 2^63-1 (no sign, no leading zero)
path   = segment *("/" segment), at most 259 bytes; the last segment equals name
name, segment = 1 to 259 bytes of UTF-8 without bytes 0x00-0x20 or 0x7f,
         "/", "\" or ":"; a segment is not "." or ".."
```

- Both attributes are optional, appear at most once, and in this order. Any
  other token after the name, including an unknown attribute, makes the
  manifest `malformed` (fail closed). Attribute names are lowercase.
- `path=` is relative to the application directory: the directory that
  contains the target's main executable. `/` is the only separator. Absolute,
  drive-relative, UNC, and `..` paths cannot be written. The collector
  compares the full loaded path with `<application directory>\<path>`
  case-insensitively, as Windows does; the manifest bytes are signed as
  written. A driver entry with `path=` therefore requires the driver to be
  loaded from inside the application directory; omit `path=` for system
  drivers.
- One entry per kind and file name (case-insensitive) remains the rule.
- A manifest without attributes is unchanged byte for byte, and a collector
  built before this format accepts only such manifests.
- `tools/manifest_tool.py` and `src/manifest_envelope.c` accept and produce
  identical bytes; `tests/fixtures/manifest_entry_cases.txt` is run through
  both.

`manifest_tool.py sign --root <application-dir>` adds `path=` to every entry
whose file name occurs exactly once under that directory, after checking the
file's SHA-256; add `--with-size` for `size=`. Entries not found are listed as
`unresolved` in the command output and signed unconstrained; an ambiguous
name, a stale digest, or a value that contradicts one already in the entries
file is an `entry_resolution` error. The entries file may carry the same
attributes directly.

The events reported for violations are listed in the
[event schema](event-schema.md).

## Publisher entries

A `publisher` entry accepts any module whose file name matches a pattern
and that carries a valid embedded Authenticode signature from a given
signer, so a third-party module update that its vendor signs does not need
a new manifest:

```text
publisher sha256:<64-hex-certificate-sha256> vendor_*.dll
publisher subject:Acme%20Software%20Ltd. acme?.dll
```

```text
publisher = "publisher" SP signer SP pattern LF
signer    = "sha256:" 64 lowercase hex digits
          / "subject:" subject
subject   = 1 to 255 bytes of UTF-8 without bytes 0x00-0x20 or 0x7f, where
            "%20" stands for a space, "%25" for "%", and "%" starts nothing else
pattern   = a name (as above) in which "*" matches any run of characters
            and "?" exactly one character
```

- `sha256:` is the SHA-256 of the leaf signing certificate (its DER
  encoding). In PowerShell:
  `(Get-AuthenticodeSignature .\vendor_audio.dll).SignerCertificate.GetCertHashString('SHA256')`.
  `manifest_tool.py` lowercases it.
- `subject:` is the certificate's simple display name (usually the subject
  CN) as `SignerCertificate.GetNameInfo('SimpleName', $false)` shows it,
  compared exactly and case-sensitively. Any certificate authority trusted on
  the endpoint can issue a certificate with that name, so prefer `sha256:`,
  and remember to update the manifest when the vendor renews the certificate.
- Patterns match the module's file name, never its directory, with ASCII
  letters compared case-insensitively.
- Publisher entries apply to modules only. A `module` entry that names the
  file always wins: the file is then checked against that entry's SHA-256,
  size and path, and publisher entries are not consulted.
- One entry per signer and pattern (patterns compare case-insensitively).
  A manifest without publisher entries is unchanged byte for byte. A
  collector built before this format rejects a manifest that contains one
  as `malformed`.

On Windows the collector checks the signature with `WinVerifyTrust` in the
user-mode collector, never in a kernel callback, without network retrieval
or revocation checks, after the module's integrity baseline has hashed the
file. It reopens the file and gives up (`manifest_signature_unverified`) if
the file's identity (volume, file index, size, write time) differs from the
one it hashed. Results are cached by that identity, so a module is checked
once per file version. A module decided by a publisher entry is reported as
`manifest_publisher_mismatch`, `manifest_publisher_unsigned`,
`manifest_signature_invalid`, or `manifest_signature_unverified` (see the
[event schema](event-schema.md)).

Limitations of this first version:

- Only embedded signatures are checked. A module signed through a catalog
  (most Windows system files) has no embedded signature and is reported as
  `manifest_publisher_unsigned`; list such modules with `module` entries.
- The signer is the leaf certificate of the primary signature. Nested
  signatures and the certificate's issuer are not used.
- The macOS and Linux collectors do not load deployment manifests, so
  publisher entries have no effect there.

## Verification and key rotation

The collector verifies the signature before interpreting the body, then
enforces the validity window and the `--manifest-min-sequence` rollback floor.
Rotate keys by supplying the outgoing and incoming public keys with repeated
`--manifest-public-key` options until every published manifest is signed by
the new key. Keep signing keys on an offline release host; distribute only
public keys and the current minimum sequence through the authenticated
launcher/control-plane channel. `--manifest-sha256` may additionally pin the
exact signed file.

## Unsigned `ac-manifest-v1`

The unsigned `ac-manifest-v1` format remains accepted only with
`--manifest-sha256` and without public keys. Do not read the expected hash
from a file stored beside the manifest; that would allow an endpoint attacker
to replace both values.
