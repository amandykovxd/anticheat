#include "attestation_response.h"

#include <string.h>

#define AC_ATTESTATION_RESPONSE_DOMAIN "ac-collector-attestation-v3"

bool ac_attestation_response(
    const AcAttestationResponseInput *input,
    uint8_t digest_out[AC_SHA256_DIGEST_SIZE])
{
    AcSha256 hash;
    size_t version_length;
    uint8_t version_length_byte;
    uint8_t format_byte;
    uint8_t sequence[8];
    size_t index;

    if (input == NULL || input->collector_version == NULL || digest_out == NULL) {
        return false;
    }
    version_length = strlen(input->collector_version);
    if (version_length == 0 || version_length > UINT8_MAX) {
        return false;
    }
    version_length_byte = (uint8_t)version_length;
    format_byte = (uint8_t)input->manifest_format;
    for (index = 0; index < sizeof(sequence); ++index) {
        sequence[index] =
            (uint8_t)(input->manifest_sequence >> (56u - index * 8u));
    }

    ac_sha256_init(&hash);
    ac_sha256_update(
        &hash,
        AC_ATTESTATION_RESPONSE_DOMAIN,
        sizeof(AC_ATTESTATION_RESPONSE_DOMAIN) - 1u);
    ac_sha256_update(&hash, input->challenge_id, sizeof(input->challenge_id));
    ac_sha256_update(&hash, input->nonce, sizeof(input->nonce));
    ac_sha256_update(&hash, input->session_id, sizeof(input->session_id));
    ac_sha256_update(&hash, &version_length_byte, sizeof(version_length_byte));
    ac_sha256_update(&hash, input->collector_version, version_length);
    ac_sha256_update(
        &hash,
        input->collector_build_id,
        sizeof(input->collector_build_id));
    ac_sha256_update(&hash, input->file_sha256, sizeof(input->file_sha256));
    ac_sha256_update(
        &hash,
        input->observed_mapped_sha256,
        sizeof(input->observed_mapped_sha256));
    ac_sha256_update(&hash, &format_byte, sizeof(format_byte));
    ac_sha256_update(&hash, sequence, sizeof(sequence));
    ac_sha256_update(
        &hash,
        input->manifest_build_id,
        sizeof(input->manifest_build_id));
    ac_sha256_update(
        &hash,
        input->manifest_sha256,
        sizeof(input->manifest_sha256));
    ac_sha256_final(&hash, digest_out);
    return true;
}

const char *ac_attested_manifest_format_name(AcAttestedManifestFormat format)
{
    switch (format) {
        case AC_ATTESTED_MANIFEST_V1: return "ac-manifest-v1";
        case AC_ATTESTED_MANIFEST_V2: return "ac-manifest-v2";
        default: return "none";
    }
}
