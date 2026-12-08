/*
 * Fuzzes the Ed25519 verifier that gates signed manifests (ed25519.c).
 *
 * 1. Hostile inputs: the first 96 bytes are taken as signature || public key
 *    and the rest as the message. Verification must terminate without
 *    undefined behavior (UBSan) and give the same answer through
 *    ac_ed25519_verify and ac_ed25519_verify_parts split at any point.
 * 2. Round trip: a key derived from the input signs the input. The signature
 *    must verify, also when the message is split into prefix and body at an
 *    input-chosen point; it must be rejected for a message differing in one
 *    byte and when S is replaced by S + L (malleability).
 */

#include "ed25519.h"
#include "ed25519_sign.h"
#include "fuzz_common.h"
#include "sha256.h"

#include <string.h>

/* The group order L, little endian. */
static const uint8_t g_order[32] = {
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
    0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    AcFuzzSigningKey key;
    uint8_t seed[32];
    uint8_t signature[64];
    uint8_t *altered;
    size_t split;

    if (size > 1024u) {
        return 0;
    }

    if (size >= 96u) {
        const uint8_t *message = data + 96;
        const size_t message_length = size - 96u;
        const bool whole = ac_ed25519_verify(data, message, message_length, data + 64);

        split = message_length == 0 ? 0 : data[0] % (message_length + 1u);
        AC_FUZZ_CHECK(whole == ac_ed25519_verify_parts(
            data, message, split, message + split, message_length - split, data + 64));
    }

    ac_sha256(data, size, seed);
    ac_fuzz_signing_key_init(&key, seed);
    ac_fuzz_ed25519_sign(&key, NULL, 0, data, size, signature);

    split = size == 0 ? 0 : seed[0] % (size + 1u);
    AC_FUZZ_CHECK(ac_ed25519_verify(signature, data, size, key.public_key));
    AC_FUZZ_CHECK(ac_ed25519_verify_parts(
        signature, data, split, data + split, size - split, key.public_key));

    /* One changed byte (or one appended byte for an empty message). */
    altered = (uint8_t *)malloc(size + 1u);
    AC_FUZZ_CHECK(altered != NULL);
    if (size != 0) {
        memcpy(altered, data, size);
    }
    altered[size] = 0;
    if (size == 0) {
        AC_FUZZ_CHECK(!ac_ed25519_verify(signature, altered, 1u, key.public_key));
    } else {
        const size_t position = seed[1] % size;
        altered[position] = (uint8_t)(altered[position] ^ (1u << (seed[2] & 7u)));
        AC_FUZZ_CHECK(!ac_ed25519_verify(signature, altered, size, key.public_key));
    }
    free(altered);

    /* S + L encodes the same scalar but is not canonical. */
    {
        unsigned int carry = 0;
        size_t index;

        for (index = 0; index < 32u; ++index) {
            const unsigned int sum = signature[32u + index] + g_order[index] + carry;
            signature[32u + index] = (uint8_t)sum;
            carry = sum >> 8u;
        }
        if (carry == 0) {
            AC_FUZZ_CHECK(!ac_ed25519_verify(signature, data, size, key.public_key));
        }
    }
    return 0;
}
