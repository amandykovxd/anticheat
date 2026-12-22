#ifndef AC_ATTESTATION_RESPONSE_H
#define AC_ATTESTATION_RESPONSE_H

#include <stdbool.h>
#include <stdint.h>

#include "sha256.h"

#define AC_ATTESTATION_RESPONSE_VERSION 3u
#define AC_ATTESTATION_RESPONSE_ID_BYTES 16u

/*
 * The authorization manifest in force when a challenge was answered. The
 * values are the format byte of the response. ac-manifest-v1 is the unsigned,
 * hash-pinned format: it has a SHA-256 but no sequence or build ID.
 */
typedef enum AcAttestedManifestFormat {
    AC_ATTESTED_MANIFEST_NONE = 0,
    AC_ATTESTED_MANIFEST_V1 = 1,
    AC_ATTESTED_MANIFEST_V2 = 2
} AcAttestedManifestFormat;

/* A manifest field that the format does not have must be zero. */
typedef struct AcAttestationResponseInput {
    uint8_t challenge_id[AC_ATTESTATION_RESPONSE_ID_BYTES];
    uint8_t nonce[AC_SHA256_DIGEST_SIZE];
    uint8_t session_id[AC_ATTESTATION_RESPONSE_ID_BYTES];
    const char *collector_version;
    uint8_t collector_build_id[AC_SHA256_DIGEST_SIZE];
    uint8_t file_sha256[AC_SHA256_DIGEST_SIZE];
    uint8_t observed_mapped_sha256[AC_SHA256_DIGEST_SIZE];
    AcAttestedManifestFormat manifest_format;
    uint64_t manifest_sequence;
    uint8_t manifest_build_id[AC_SHA256_DIGEST_SIZE];
    uint8_t manifest_sha256[AC_SHA256_DIGEST_SIZE];
} AcAttestationResponseInput;

/*
 * Computes the version 3 response to a server challenge:
 *
 *   SHA256("ac-collector-attestation-v3" || challenge_id || nonce ||
 *          session_id || u8(length(version)) || version ||
 *          collector_build_id || file_sha256 || observed_mapped_sha256 ||
 *          u8(manifest_format) || u64be(manifest_sequence) ||
 *          manifest_build_id || manifest_sha256)
 *
 * Every field but the length-prefixed version has a fixed size, so no two
 * inputs share an encoding. Returns false when the version is empty or longer
 * than 255 bytes.
 */
bool ac_attestation_response(
    const AcAttestationResponseInput *input,
    uint8_t digest_out[AC_SHA256_DIGEST_SIZE]);

/* The `manifest_format` value of the event: "none" or the manifest header. */
const char *ac_attested_manifest_format_name(AcAttestedManifestFormat format);

#endif
