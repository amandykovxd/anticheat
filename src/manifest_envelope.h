#ifndef AC_MANIFEST_ENVELOPE_H
#define AC_MANIFEST_ENVELOPE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ed25519.h"
#include "sha256.h"

#define AC_MANIFEST_ENVELOPE_MAX_BYTES (4u * 1024u * 1024u)
#define AC_MANIFEST_ENVELOPE_MAX_ENTRIES 8192u
#define AC_MANIFEST_ENVELOPE_MAX_KEYS 8u
#define AC_MANIFEST_ENVELOPE_KEY_ID_BYTES 8u
#define AC_MANIFEST_ENVELOPE_KEY_ID_HEX_SIZE 17u
#define AC_MANIFEST_ENVELOPE_APPLICATION_SIZE 65u
#define AC_MANIFEST_ENVELOPE_FILE_NAME_SIZE 260u
#define AC_MANIFEST_ENVELOPE_PATH_SIZE 260u
#define AC_MANIFEST_ENVELOPE_SUBJECT_SIZE 256u

typedef enum AcManifestEnvelopeStatus {
    AC_MANIFEST_ENVELOPE_OK = 0,
    AC_MANIFEST_ENVELOPE_MALFORMED,
    AC_MANIFEST_ENVELOPE_UNKNOWN_KEY,
    AC_MANIFEST_ENVELOPE_BAD_SIGNATURE,
    AC_MANIFEST_ENVELOPE_NOT_YET_VALID,
    AC_MANIFEST_ENVELOPE_EXPIRED,
    AC_MANIFEST_ENVELOPE_ROLLBACK,
    AC_MANIFEST_ENVELOPE_ENTRY_REJECTED
} AcManifestEnvelopeStatus;

typedef enum AcManifestEnvelopeEntryKind {
    AC_MANIFEST_ENVELOPE_MODULE = 1,
    AC_MANIFEST_ENVELOPE_DRIVER = 2,
    AC_MANIFEST_ENVELOPE_PUBLISHER = 3
} AcManifestEnvelopeEntryKind;

/* How a publisher entry names the Authenticode signer. */
typedef enum AcManifestSignerKind {
    AC_MANIFEST_SIGNER_NONE = 0,
    AC_MANIFEST_SIGNER_SHA256 = 1,
    AC_MANIFEST_SIGNER_SUBJECT = 2
} AcManifestSignerKind;

typedef struct AcManifestEnvelopeTrust {
    const uint8_t (*public_keys)[AC_ED25519_PUBLIC_KEY_SIZE];
    size_t key_count;
    uint64_t now_unix;
    uint64_t minimum_sequence;
} AcManifestEnvelopeTrust;

typedef struct AcManifestEnvelope {
    char application[AC_MANIFEST_ENVELOPE_APPLICATION_SIZE];
    char build_id[AC_SHA256_HEX_SIZE];
    char key_id[AC_MANIFEST_ENVELOPE_KEY_ID_HEX_SIZE];
    uint64_t sequence;
    uint64_t not_before;
    uint64_t not_after;
    size_t entry_count;
} AcManifestEnvelope;

/*
 * One entry line, either
 *
 *   <kind> SP <sha256> SP <file-name> [SP "size=" <decimal>] [SP "path=" <rel-path>]
 *
 * or
 *
 *   "publisher" SP <signer> SP <name-pattern>
 *
 * `file_name` is NUL-terminated UTF-8 without path separators. `has_size`
 * and `size` carry the optional exact file size in bytes. `path` is empty
 * when absent; otherwise it is the '/'-separated path of the file relative
 * to the application directory, and its last segment equals `file_name`.
 *
 * For a publisher entry `file_name` holds the module name pattern ('*' and
 * '?' are wildcards), `signer_kind` says how the signer is named, `sha256`
 * holds the SHA-256 of the signing certificate for "sha256:<hex>", and
 * `subject` holds the decoded signer name for "subject:<name>" ("%20" is a
 * space and "%25" a percent sign in the line form).
 */
typedef struct AcManifestEnvelopeEntry {
    AcManifestEnvelopeEntryKind kind;
    uint8_t sha256[AC_SHA256_DIGEST_SIZE];
    char file_name[AC_MANIFEST_ENVELOPE_FILE_NAME_SIZE];
    bool has_size;
    uint64_t size;
    char path[AC_MANIFEST_ENVELOPE_PATH_SIZE];
    AcManifestSignerKind signer_kind;
    char subject[AC_MANIFEST_ENVELOPE_SUBJECT_SIZE];
} AcManifestEnvelopeEntry;

/*
 * The Authenticode signer of a file as the platform verified it: the SHA-256
 * of the leaf signing certificate (DER) and its simple display name as UTF-8
 * (empty when it was not available).
 */
typedef struct AcManifestSigner {
    uint8_t certificate_sha256[AC_SHA256_DIGEST_SIZE];
    char subject[AC_MANIFEST_ENVELOPE_SUBJECT_SIZE];
} AcManifestSigner;

/*
 * Receives one entry after the signature, validity window, and rollback floor
 * have been accepted. Returning false aborts with
 * AC_MANIFEST_ENVELOPE_ENTRY_REJECTED.
 */
typedef bool (*AcManifestEnvelopeEntryCallback)(
    void *user,
    const AcManifestEnvelopeEntry *entry);

/*
 * Parses one entry line, without its LF, by the grammar above. Used by
 * ac_manifest_envelope_verify after the signature is accepted; exposed so the
 * grammar can be tested and fuzzed without signing. `entry_out` is zeroed on
 * failure.
 */
bool ac_manifest_envelope_parse_entry(
    const char *text,
    size_t length,
    AcManifestEnvelopeEntry *entry_out);

/*
 * Verifies an ac-manifest-v2 document. The signature is checked before any
 * field of the signed body is interpreted. On any failure, entries already
 * delivered to the callback must be discarded by the caller.
 */
AcManifestEnvelopeStatus ac_manifest_envelope_verify(
    const uint8_t *data,
    size_t size,
    const AcManifestEnvelopeTrust *trust,
    AcManifestEnvelope *envelope_out,
    AcManifestEnvelopeEntryCallback callback,
    void *user);

/*
 * True when the UTF-8 file name `name` matches a publisher entry's pattern:
 * '*' matches any run of characters (also none), '?' exactly one character,
 * and other characters compare with ASCII case folding, as the collector
 * compares file names.
 */
bool ac_manifest_pattern_match(const char *pattern, const char *name);

/*
 * True when `signer` is the one a publisher entry names: the certificate
 * SHA-256 for "sha256:", or the exact (case-sensitive) subject for
 * "subject:". False for any other entry kind.
 */
bool ac_manifest_signer_matches(
    const AcManifestEnvelopeEntry *entry,
    const AcManifestSigner *signer);

void ac_manifest_envelope_key_id(
    const uint8_t public_key[AC_ED25519_PUBLIC_KEY_SIZE],
    char key_id_out[AC_MANIFEST_ENVELOPE_KEY_ID_HEX_SIZE]);

const char *ac_manifest_envelope_status_name(AcManifestEnvelopeStatus status);

#endif
