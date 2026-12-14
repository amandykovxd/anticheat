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
