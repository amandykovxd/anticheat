#ifndef AC_FUZZ_ED25519_SIGN_H
#define AC_FUZZ_ED25519_SIGN_H

/*
 * Ed25519 signing for the fuzz harnesses only. The collector verifies and
 * never signs; harnesses sign fuzzer-generated documents so the parsers
 * behind the signature check are reachable.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct AcFuzzSigningKey {
    uint8_t scalar[32];      /* clamped secret scalar a */
    uint8_t nonce_seed[32];  /* second half of SHA-512(seed) */
    uint8_t public_key[32];  /* encoded [a]B */
    uint8_t fixed_r[32];     /* nonce for ac_fuzz_ed25519_sign_fast */
    uint8_t fixed_big_r[32]; /* encoded [fixed_r]B */
} AcFuzzSigningKey;

void ac_fuzz_signing_key_init(AcFuzzSigningKey *key, const uint8_t seed[32]);

/* RFC 8032 deterministic signature over prefix || message. */
void ac_fuzz_ed25519_sign(
    const AcFuzzSigningKey *key,
    const void *prefix,
    size_t prefix_length,
    const void *message,
    size_t message_length,
    uint8_t signature[64]);

/*
 * Same signature equation with a nonce fixed per key, so signing costs no
 * scalar multiplication. Nonce reuse leaks the key, which is irrelevant for
 * a throwaway fuzzing key; verifiers cannot tell the difference.
 */
void ac_fuzz_ed25519_sign_fast(
    const AcFuzzSigningKey *key,
    const void *prefix,
    size_t prefix_length,
    const void *message,
    size_t message_length,
    uint8_t signature[64]);

#endif
