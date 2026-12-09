#ifndef AC_MANIFEST_H
#define AC_MANIFEST_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <wchar.h>

#include "manifest_envelope.h"
#include "sha256.h"

typedef enum AcManifestKind {
    AC_MANIFEST_MODULE = 1,
    AC_MANIFEST_DRIVER = 2
} AcManifestKind;

typedef enum AcManifestMatch {
    AC_MANIFEST_NOT_LISTED = 0,
    AC_MANIFEST_AUTHORIZED = 1,
    AC_MANIFEST_HASH_MISMATCH = 2,
    AC_MANIFEST_SIZE_MISMATCH = 3,
    AC_MANIFEST_PATH_MISMATCH = 4
} AcManifestMatch;

/*
 * `relative_path` is the entry's path= attribute with '/' replaced by '\',
 * relative to the application directory (the directory that contains the
 * target's main executable). Empty when the entry has no path constraint.
 */
typedef struct AcManifestEntry {
    wchar_t file_name[260];
    wchar_t relative_path[AC_MANIFEST_ENVELOPE_PATH_SIZE];
    uint8_t sha256[AC_SHA256_DIGEST_SIZE];
    uint64_t size;
    bool has_size;
    AcManifestKind kind;
} AcManifestEntry;

typedef struct AcManifest {
    AcManifestEntry *entries;
    size_t count;
    size_t capacity;
    char file_sha256[AC_SHA256_HEX_SIZE];
    bool trusted;
    bool signed_envelope;
    AcManifestEnvelope envelope;
    const char *rejection_reason;
} AcManifest;

/*
 * Trust inputs supplied by the launcher or control plane. A signed manifest
 * requires at least one public key; the optional hash pin is checked in
 * addition to the signature. `now_unix` is the caller's wall clock.
 */
typedef struct AcManifestTrust {
    const wchar_t *expected_sha256;
    const uint8_t (*public_keys)[AC_ED25519_PUBLIC_KEY_SIZE];
    size_t public_key_count;
    uint64_t minimum_sequence;
    uint64_t now_unix;
} AcManifestTrust;

void ac_manifest_init(AcManifest *manifest);
void ac_manifest_free(AcManifest *manifest);
bool ac_manifest_load_pinned(
    AcManifest *manifest,
    const wchar_t *path,
    const wchar_t *expected_sha256);
bool ac_manifest_load_signed(
    AcManifest *manifest,
    const wchar_t *path,
    const AcManifestTrust *trust);

/* Entry of `kind` whose file name equals the base name of `path`, or NULL. */
const AcManifestEntry *ac_manifest_lookup(
    const AcManifest *manifest,
    AcManifestKind kind,
    const wchar_t *path);

/*
 * Pre-hash check from file metadata: AC_MANIFEST_SIZE_MISMATCH when the entry
 * has a size= constraint that `file_size` violates, AC_MANIFEST_NOT_LISTED
 * when no entry names the file, and AC_MANIFEST_AUTHORIZED otherwise (the
 * size alone does not authorize the file; call ac_manifest_match next).
 */
AcManifestMatch ac_manifest_match_size(
    const AcManifest *manifest,
    AcManifestKind kind,
    const wchar_t *path,
    uint64_t file_size);

/*
 * Full check of a loaded file, in this order: listed by base name, size,
 * SHA-256, then location. `application_root` is the directory of the
 * target's main executable; when it is NULL an entry with a path= constraint
 * fails closed with AC_MANIFEST_PATH_MISMATCH. Paths compare
 * case-insensitively, as Windows does.
 */
AcManifestMatch ac_manifest_match(
    const AcManifest *manifest,
    AcManifestKind kind,
    const wchar_t *application_root,
    const wchar_t *path,
    uint64_t file_size,
    const uint8_t sha256[AC_SHA256_DIGEST_SIZE]);
AcManifestMatch ac_manifest_match_hex(
    const AcManifest *manifest,
    AcManifestKind kind,
    const wchar_t *application_root,
    const wchar_t *path,
    uint64_t file_size,
    const char *sha256_hex);

/* Stable `reason` value of a non-authorized match. */
const char *ac_manifest_match_reason(AcManifestMatch match, AcManifestKind kind);

#endif
