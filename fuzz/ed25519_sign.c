/*
 * Fuzzing-only Ed25519 signer. It includes the production verifier so it
 * reuses that file's field, group and scalar arithmetic instead of carrying a
 * second copy; fuzz targets link this file in place of src/ed25519.c. It is
 * never part of a shipped binary.
 */

#include "ed25519.c"

#include "ed25519_sign.h"

void ac_fuzz_signing_key_init(AcFuzzSigningKey *key, const uint8_t seed[32])
{
    uint8_t digest[AC_SHA512_DIGEST_SIZE];
    uint8_t wide[AC_SHA512_DIGEST_SIZE];
    AcGf point[4];

    ac_sha512(seed, 32u, digest);
    digest[0] &= 248u;
    digest[31] &= 127u;
    digest[31] |= 64u;
    memcpy(key->scalar, digest, 32u);
    memcpy(key->nonce_seed, digest + 32, 32u);

    ac_point_scalarbase(point, key->scalar);
    ac_point_pack(key->public_key, point);

    ac_sha512(key->nonce_seed, 32u, wide);
    ac_scalar_reduce(key->fixed_r, wide);
    ac_point_scalarbase(point, key->fixed_r);
    ac_point_pack(key->fixed_big_r, point);
}

/* S = r + H(R || A || prefix || message) * a mod L. */
static void ac_fuzz_finish_signature(
    const AcFuzzSigningKey *key,
    const uint8_t r[32],
    const void *prefix,
    size_t prefix_length,
    const void *message,
    size_t message_length,
    uint8_t signature[64])
{
    AcSha512 hash;
    uint8_t digest[AC_SHA512_DIGEST_SIZE];
    uint8_t challenge[32];
    int64_t wide[64];
    size_t i;
    size_t j;

    ac_sha512_init(&hash);
    ac_sha512_update(&hash, signature, 32u);
    ac_sha512_update(&hash, key->public_key, 32u);
    if (prefix_length != 0) {
        ac_sha512_update(&hash, prefix, prefix_length);
    }
    if (message_length != 0) {
        ac_sha512_update(&hash, message, message_length);
    }
    ac_sha512_final(&hash, digest);
    ac_scalar_reduce(challenge, digest);

    memset(wide, 0, sizeof(wide));
    for (i = 0; i < 32u; ++i) {
        wide[i] = r[i];
    }
    for (i = 0; i < 32u; ++i) {
        for (j = 0; j < 32u; ++j) {
            wide[i + j] += (int64_t)challenge[i] * (int64_t)key->scalar[j];
        }
    }
    ac_scalar_mod_order(signature + 32, wide);
}

void ac_fuzz_ed25519_sign(
    const AcFuzzSigningKey *key,
    const void *prefix,
    size_t prefix_length,
    const void *message,
    size_t message_length,
    uint8_t signature[64])
{
    AcSha512 hash;
    uint8_t digest[AC_SHA512_DIGEST_SIZE];
    uint8_t r[32];
    AcGf point[4];

    ac_sha512_init(&hash);
    ac_sha512_update(&hash, key->nonce_seed, 32u);
    if (prefix_length != 0) {
        ac_sha512_update(&hash, prefix, prefix_length);
    }
    if (message_length != 0) {
        ac_sha512_update(&hash, message, message_length);
    }
    ac_sha512_final(&hash, digest);
    ac_scalar_reduce(r, digest);

    ac_point_scalarbase(point, r);
    ac_point_pack(signature, point);
    ac_fuzz_finish_signature(
        key, r, prefix, prefix_length, message, message_length, signature);
}

void ac_fuzz_ed25519_sign_fast(
    const AcFuzzSigningKey *key,
    const void *prefix,
    size_t prefix_length,
    const void *message,
    size_t message_length,
    uint8_t signature[64])
{
    memcpy(signature, key->fixed_big_r, 32u);
    ac_fuzz_finish_signature(
        key, key->fixed_r, prefix, prefix_length, message, message_length, signature);
}
