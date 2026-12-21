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
    AC_MANIFEST_PATH_MISMATCH = 4,
    /* Publisher entries: the module is validly signed by someone else, */
    AC_MANIFEST_PUBLISHER_MISMATCH = 5,
    /* has no Authenticode signature, embedded or from a catalog, */
    AC_MANIFEST_UNSIGNED = 6,
    /* has a signature that does not verify or chains to no trusted root, */
    AC_MANIFEST_SIGNATURE_INVALID = 7,
    /* or could not be checked (I/O error, file changed, internal failure). */
    AC_MANIFEST_SIGNATURE_UNVERIFIED = 8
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

/*
 * `publishers` holds the `publisher` entries of a signed manifest, in
 * manifest order; `file_name` is the module name pattern.
 */
typedef struct AcManifest {
    AcManifestEntry *entries;
    size_t count;
    size_t capacity;
    AcManifestEnvelopeEntry *publishers;
    size_t publisher_count;
    size_t publisher_capacity;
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

/* Outcome of an Authenticode check of one file. */
typedef enum AcAuthenticodeState {
    AC_AUTHENTICODE_VERIFIED = 0,
    AC_AUTHENTICODE_UNSIGNED = 1,
    AC_AUTHENTICODE_INVALID = 2,
    AC_AUTHENTICODE_UNVERIFIED = 3
} AcAuthenticodeState;

/*
 * The signature an Authenticode result describes: the file's own (embedded)
 * signature, or the signature of a system catalog that lists the file's
 * hash. NONE when neither was found or the check stopped before either.
 */
typedef enum AcAuthenticodeSource {
    AC_AUTHENTICODE_SOURCE_NONE = 0,
    AC_AUTHENTICODE_SOURCE_EMBEDDED = 1,
    AC_AUTHENTICODE_SOURCE_CATALOG = 2
} AcAuthenticodeSource;

/*
 * `status` is the WinVerifyTrust result (an HRESULT; 0 when verified), or
 * the error of the step that stopped the check. `signer` is filled only when
 * `state` is AC_AUTHENTICODE_VERIFIED.
 */
typedef struct AcAuthenticodeResult {
    AcAuthenticodeState state;
    AcAuthenticodeSource source;
    uint32_t status;
    bool from_cache;
    AcManifestSigner signer;
} AcAuthenticodeResult;

/* The identity the collector already tracks for a module file. */
typedef struct AcAuthenticodeFileKey {
    uint64_t size;
    uint64_t write_time;
    uint64_t file_index;
    uint32_t volume_serial;
} AcAuthenticodeFileKey;

/*
 * True when the module at `path` is decided by publisher entries: no module
 * entry names it and at least one publisher pattern matches its base name.
 * Publisher entries apply to modules only.
 */
bool ac_manifest_publisher_applies(
    const AcManifest *manifest,
    AcManifestKind kind,
    const wchar_t *path);

/*
 * Decides a module that ac_manifest_publisher_applies selected:
 * AC_MANIFEST_AUTHORIZED when a publisher entry whose pattern matches names
 * the verified signer, otherwise the mismatch, unsigned, invalid, or
 * unverified result. AC_MANIFEST_NOT_LISTED when no publisher entry applies.
 */
AcManifestMatch ac_manifest_match_publisher(
    const AcManifest *manifest,
    const wchar_t *path,
    const AcAuthenticodeResult *result);

/*
 * Verifies the Authenticode signature of `path` with WinVerifyTrust in user
 * mode, without network retrieval or revocation checks. The embedded
 * signature is checked first; a file without one is looked up in the system
 * catalog database by its SHA-256 Authenticode hash, and the first catalog
 * that lists it is verified instead. No catalog listing it leaves the file
 * AC_AUTHENTICODE_UNSIGNED; a lookup that fails makes it
 * AC_AUTHENTICODE_UNVERIFIED. The file is opened once and its identity must
 * equal `key`, otherwise the result is AC_AUTHENTICODE_UNVERIFIED. Results
 * are cached by `key` (a bounded, process-wide cache); a NULL key disables
 * the cache.
 */
void ac_authenticode_verify(
    const wchar_t *path,
    const AcAuthenticodeFileKey *key,
    AcAuthenticodeResult *result_out);

/* Maps a WinVerifyTrust result to a state. */
AcAuthenticodeState ac_authenticode_classify(uint32_t status);

/* Empties the cache used by ac_authenticode_verify. */
void ac_authenticode_cache_reset(void);

/* Stable `reason` value of a non-authorized match. */
const char *ac_manifest_match_reason(AcManifestMatch match, AcManifestKind kind);

#endif
