/*
 * Fuzzes ac_manifest_envelope_verify, the parser for signed allow-list
 * manifests (ac-manifest-v2) that the collector loads from disk.
 *
 * The signature is checked before the body is interpreted, so random bytes
 * would never get past it. Byte 0 therefore selects a mode:
 *  - bit 0 set ("signed"): the remaining bytes are a manifest body; the
 *    harness signs it with the test key and appends the trailer, so every
 *    input reaches the body parser;
 *  - bit 0 clear ("raw"): the remaining bytes are a whole document, which
 *    exercises the trailer and signature parsing.
 * Bits 1-7 name the entry the callback rejects (127: none).
 *
 * Invariants:
 *  - a document the harness signed is never reported as an unknown key or a
 *    bad signature;
 *  - an accepted document has a valid header (application charset, 64-digit
 *    build id, validity window around "now", sequence at the rollback floor)
 *    and delivered exactly entry_count entries;
 *  - every delivered file name is 1..259 bytes of well-formed UTF-8 with no
 *    control character, space or path separator;
 *  - a delivered size= is at most 2^63 - 1 and is zero when absent;
 *  - a delivered path= is 1..259 bytes of the same alphabet plus '/', has no
 *    empty, "." or ".." segment (so it is never absolute), and its last
 *    segment equals the file name byte for byte;
 *  - a delivered publisher entry has a name pattern of the file-name
 *    alphabet, no size= or path=, and names its signer either by SHA-256 or
 *    by a 1..255-byte UTF-8 subject without control characters;
 *  - every parsed entry re-renders into a line that parses back to the same
 *    entry, so the line form is canonical; the bytes after the mode byte are
 *    also parsed as a lone entry line under the same invariants;
 *  - the callback's refusal ends verification with ENTRY_REJECTED at once;
 *  - a failed verification leaves the output envelope zeroed;
 *  - the same document is never accepted under an unrelated key.
 */

#include "ed25519_sign.h"
#include "fuzz_common.h"
#include "manifest_envelope.h"

#include <stdio.h>
#include <string.h>

#define AC_FUZZ_NOW 1800000000ull
#define AC_FUZZ_MINIMUM_SEQUENCE 2ull
#define AC_FUZZ_TRAILER_SIZE (18u + 16u + 1u + 128u + 1u)

static const char g_signature_context[] = "ac-manifest-signature-v1";

/* Public key of seed 00..1f, as in tests/test_portable.c (g_manifest_key_a). */
static const uint8_t g_expected_public_key[32] = {
    0x03, 0xa1, 0x07, 0xbf, 0xf3, 0xce, 0x10, 0xbe,
    0x1d, 0x70, 0xdd, 0x18, 0xe7, 0x4b, 0xc0, 0x99,
    0x67, 0xe4, 0xd6, 0x30, 0x9b, 0xa5, 0x0d, 0x5f,
    0x1d, 0xdc, 0x86, 0x64, 0x12, 0x55, 0x31, 0xb8
};

/* g_manifest_key_b in tests/test_portable.c. */
static const uint8_t g_other_public_key[32] = {
    0x29, 0xac, 0xba, 0xe1, 0x41, 0xbc, 0xca, 0xf0,
    0xb2, 0x2e, 0x1a, 0x94, 0xd3, 0x4d, 0x0b, 0xc7,
    0x36, 0x1e, 0x52, 0x6d, 0x0b, 0xfe, 0x12, 0xc8,
    0x97, 0x94, 0xbc, 0x93, 0x22, 0x96, 0x6d, 0xd7
};

typedef struct AcFuzzSink {
    size_t delivered;
    size_t reject_at;
    bool stopped;
} AcFuzzSink;

static void ac_fuzz_check_name_bytes(const char *text, size_t length, bool allow_slash)
{
    size_t index;

    for (index = 0; index < length; ++index) {
        const uint8_t value = (uint8_t)text[index];
        AC_FUZZ_CHECK(value > 0x20u && value != 0x7fu);
        AC_FUZZ_CHECK(value != '\\' && value != ':');
        AC_FUZZ_CHECK(allow_slash || value != '/');
    }
    AC_FUZZ_CHECK(ac_fuzz_valid_utf8((const uint8_t *)text, length));
}

/* Writes the canonical line of an entry; returns its length. */
static size_t ac_fuzz_render_entry(
    const AcManifestEnvelopeEntry *entry,
    char *output,
    size_t capacity)
{
    static const char hex_digits[] = "0123456789abcdef";
    size_t length = 0;
    size_t index;
    int written;

    if (entry->kind == AC_MANIFEST_ENVELOPE_PUBLISHER) {
        if (entry->signer_kind == AC_MANIFEST_SIGNER_SHA256) {
            memcpy(output, "publisher sha256:", 17u);
            length = 17u;
            for (index = 0; index < AC_SHA256_DIGEST_SIZE; ++index) {
                output[length++] = hex_digits[entry->sha256[index] >> 4];
                output[length++] = hex_digits[entry->sha256[index] & 15u];
            }
        } else {
            memcpy(output, "publisher subject:", 18u);
            length = 18u;
            for (index = 0; entry->subject[index] != '\0'; ++index) {
                AC_FUZZ_CHECK(length + 3u < capacity);
                if (entry->subject[index] == ' ' || entry->subject[index] == '%') {
                    output[length++] = '%';
                    output[length++] = '2';
                    output[length++] = entry->subject[index] == ' ' ? '0' : '5';
                } else {
                    output[length++] = entry->subject[index];
                }
            }
        }
        written = snprintf(output + length, capacity - length, " %s", entry->file_name);
        AC_FUZZ_CHECK(written > 0 && (size_t)written < capacity - length);
        return length + (size_t)written;
    }

    memcpy(output, entry->kind == AC_MANIFEST_ENVELOPE_DRIVER ? "driver " : "module ", 7u);
    length = 7u;
    for (index = 0; index < AC_SHA256_DIGEST_SIZE; ++index) {
        output[length++] = hex_digits[entry->sha256[index] >> 4];
        output[length++] = hex_digits[entry->sha256[index] & 15u];
    }
    written = snprintf(output + length, capacity - length, " %s", entry->file_name);
    AC_FUZZ_CHECK(written > 0 && (size_t)written < capacity - length);
    length += (size_t)written;
    if (entry->has_size) {
        written = snprintf(
            output + length, capacity - length, " size=%llu", (unsigned long long)entry->size);
        AC_FUZZ_CHECK(written > 0 && (size_t)written < capacity - length);
        length += (size_t)written;
    }
    if (entry->path[0] != '\0') {
        written = snprintf(output + length, capacity - length, " path=%s", entry->path);
        AC_FUZZ_CHECK(written > 0 && (size_t)written < capacity - length);
        length += (size_t)written;
    }
    return length;
}

/*
 * Invariants of every parsed entry: the attribute grammar holds, and the
 * entry re-renders into a line that parses back to the same entry (the line
 * form is canonical, as tools/manifest_tool.py requires).
 */
static void ac_fuzz_check_entry(const AcManifestEnvelopeEntry *entry)
{
    const size_t name_length = strlen(entry->file_name);
    const size_t path_length = strlen(entry->path);
    char line[7u + 64u + 1u + AC_MANIFEST_ENVELOPE_FILE_NAME_SIZE + 26u +
              6u + AC_MANIFEST_ENVELOPE_PATH_SIZE];
    AcManifestEnvelopeEntry reparsed;
    size_t line_length;

    AC_FUZZ_CHECK(entry->kind == AC_MANIFEST_ENVELOPE_MODULE ||
                  entry->kind == AC_MANIFEST_ENVELOPE_DRIVER ||
                  entry->kind == AC_MANIFEST_ENVELOPE_PUBLISHER);
    AC_FUZZ_CHECK(name_length >= 1u && name_length < AC_MANIFEST_ENVELOPE_FILE_NAME_SIZE);
    ac_fuzz_check_name_bytes(entry->file_name, name_length, false);

    if (entry->kind == AC_MANIFEST_ENVELOPE_PUBLISHER) {
        const size_t subject_length = strlen(entry->subject);
        size_t index;

        AC_FUZZ_CHECK(!entry->has_size && entry->size == 0u && path_length == 0u);
        if (entry->signer_kind == AC_MANIFEST_SIGNER_SUBJECT) {
            AC_FUZZ_CHECK(subject_length >= 1u &&
                          subject_length < AC_MANIFEST_ENVELOPE_SUBJECT_SIZE);
            for (index = 0; index < subject_length; ++index) {
                const uint8_t value = (uint8_t)entry->subject[index];
                AC_FUZZ_CHECK(value >= 0x20u && value != 0x7fu);
            }
            AC_FUZZ_CHECK(ac_fuzz_valid_utf8((const uint8_t *)entry->subject, subject_length));
        } else {
            AC_FUZZ_CHECK(entry->signer_kind == AC_MANIFEST_SIGNER_SHA256);
            AC_FUZZ_CHECK(subject_length == 0u);
        }
    } else {
        AC_FUZZ_CHECK(entry->signer_kind == AC_MANIFEST_SIGNER_NONE &&
                      entry->subject[0] == '\0');
    }

    /* size=: canonical decimal at most 2^63 - 1; zero when absent. */
    AC_FUZZ_CHECK(entry->size <= 9223372036854775807ull);
    AC_FUZZ_CHECK(entry->has_size || entry->size == 0u);

    /* path=: relative, no empty, "." or ".." segment, ends in the file name. */
    AC_FUZZ_CHECK(path_length < AC_MANIFEST_ENVELOPE_PATH_SIZE);
    if (path_length != 0) {
        const char *segment = entry->path;

        ac_fuzz_check_name_bytes(entry->path, path_length, true);
        for (;;) {
            const char *slash = strchr(segment, '/');
            const size_t segment_length =
                slash == NULL ? strlen(segment) : (size_t)(slash - segment);

            AC_FUZZ_CHECK(segment_length != 0);
            AC_FUZZ_CHECK(!(segment_length == 1u && segment[0] == '.'));
            AC_FUZZ_CHECK(!(segment_length == 2u && segment[0] == '.' && segment[1] == '.'));
            if (slash == NULL) {
                AC_FUZZ_CHECK(segment_length == name_length &&
                              memcmp(segment, entry->file_name, name_length) == 0);
                break;
            }
            segment = slash + 1;
        }
    }

    line_length = ac_fuzz_render_entry(entry, line, sizeof(line));
    AC_FUZZ_CHECK(ac_manifest_envelope_parse_entry(line, line_length, &reparsed));
    AC_FUZZ_CHECK(reparsed.kind == entry->kind);
    AC_FUZZ_CHECK(memcmp(reparsed.sha256, entry->sha256, sizeof(reparsed.sha256)) == 0);
    AC_FUZZ_CHECK(strcmp(reparsed.file_name, entry->file_name) == 0);
    AC_FUZZ_CHECK(reparsed.has_size == entry->has_size && reparsed.size == entry->size);
    AC_FUZZ_CHECK(strcmp(reparsed.path, entry->path) == 0);
    AC_FUZZ_CHECK(reparsed.signer_kind == entry->signer_kind);
    AC_FUZZ_CHECK(strcmp(reparsed.subject, entry->subject) == 0);
}

static bool ac_fuzz_entry(void *user, const AcManifestEnvelopeEntry *entry)
{
    AcFuzzSink *sink = (AcFuzzSink *)user;

    AC_FUZZ_CHECK(!sink->stopped);
    AC_FUZZ_CHECK(entry != NULL);
    ac_fuzz_check_entry(entry);

    if (sink->delivered == sink->reject_at) {
        sink->stopped = true;
        return false;
    }
    ++sink->delivered;
    return true;
}

static bool ac_fuzz_lower_hex(const char *text, size_t length)
{
    size_t index;

    for (index = 0; index < length; ++index) {
        if (!((text[index] >= '0' && text[index] <= '9') ||
              (text[index] >= 'a' && text[index] <= 'f'))) {
            return false;
        }
    }
    return true;
}

static void ac_fuzz_check_envelope(
    AcManifestEnvelopeStatus status,
    const AcManifestEnvelope *envelope,
    const AcFuzzSink *sink,
    const char *key_id)
{
    AC_FUZZ_CHECK(strcmp(ac_manifest_envelope_status_name(status), "unknown") != 0);
    if (status == AC_MANIFEST_ENVELOPE_ENTRY_REJECTED) {
        AC_FUZZ_CHECK(sink->stopped && sink->delivered == sink->reject_at);
    } else {
        AC_FUZZ_CHECK(!sink->stopped);
    }
    if (status != AC_MANIFEST_ENVELOPE_OK) {
        AC_FUZZ_CHECK(envelope->entry_count == 0 && envelope->sequence == 0 &&
                      envelope->application[0] == '\0');
        return;
    }

    AC_FUZZ_CHECK(envelope->entry_count > 0);
    AC_FUZZ_CHECK(envelope->entry_count == sink->delivered);
    AC_FUZZ_CHECK(envelope->entry_count <= AC_MANIFEST_ENVELOPE_MAX_ENTRIES);
    AC_FUZZ_CHECK(envelope->sequence >= AC_FUZZ_MINIMUM_SEQUENCE);
    AC_FUZZ_CHECK(envelope->not_before <= AC_FUZZ_NOW && AC_FUZZ_NOW < envelope->not_after);
    AC_FUZZ_CHECK(strlen(envelope->build_id) == AC_SHA256_HEX_SIZE - 1u);
    AC_FUZZ_CHECK(ac_fuzz_lower_hex(envelope->build_id, AC_SHA256_HEX_SIZE - 1u));
    AC_FUZZ_CHECK(strcmp(envelope->key_id, key_id) == 0);
    {
        const size_t length = strlen(envelope->application);
        size_t index;

        AC_FUZZ_CHECK(length >= 1u && length < AC_MANIFEST_ENVELOPE_APPLICATION_SIZE);
        for (index = 0; index < length; ++index) {
            const char value = envelope->application[index];
            AC_FUZZ_CHECK((value >= 'A' && value <= 'Z') || (value >= 'a' && value <= 'z') ||
                          (value >= '0' && value <= '9') ||
                          value == '.' || value == '_' || value == '-');
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static AcFuzzSigningKey key;
    static char key_id[AC_MANIFEST_ENVELOPE_KEY_ID_HEX_SIZE];
    static bool initialized = false;
    static const char hex_digits[] = "0123456789abcdef";
    uint8_t trusted[1][AC_ED25519_PUBLIC_KEY_SIZE];
    uint8_t untrusted[1][AC_ED25519_PUBLIC_KEY_SIZE];
    AcManifestEnvelopeTrust trust;
    AcManifestEnvelope envelope;
    AcManifestEnvelopeStatus status;
    AcFuzzSink sink;
    uint8_t *document;
    size_t document_size;
    bool signed_mode;
    bool well_formed_trailer = false;

    if (size == 0 || size > 256u * 1024u) {
        return 0;
    }
    if (!initialized) {
        uint8_t seed[32];
        size_t index;

        for (index = 0; index < sizeof(seed); ++index) {
            seed[index] = (uint8_t)index;
        }
        ac_fuzz_signing_key_init(&key, seed);
        AC_FUZZ_CHECK(memcmp(key.public_key, g_expected_public_key, 32u) == 0);
        ac_manifest_envelope_key_id(key.public_key, key_id);
        initialized = true;
    }

    /* The entry grammar on its own: any accepted line obeys the invariants. */
    {
        AcManifestEnvelopeEntry entry;

        if (ac_manifest_envelope_parse_entry((const char *)data + 1, size - 1u, &entry)) {
            ac_fuzz_check_entry(&entry);
        } else {
            AC_FUZZ_CHECK(entry.file_name[0] == '\0' && !entry.has_size &&
                          entry.path[0] == '\0' &&
                          entry.signer_kind == AC_MANIFEST_SIGNER_NONE);
        }
    }

    signed_mode = (data[0] & 1u) != 0;
    sink.delivered = 0;
    sink.reject_at = (data[0] >> 1) == 127u ? SIZE_MAX : (size_t)(data[0] >> 1);
    sink.stopped = false;

    if (signed_mode) {
        const uint8_t *body = data + 1;
        const size_t body_size = size - 1u;
        uint8_t signature[64];
        char *trailer;
        size_t index;

        document_size = body_size + AC_FUZZ_TRAILER_SIZE;
        document = (uint8_t *)malloc(document_size);
        AC_FUZZ_CHECK(document != NULL);
        memcpy(document, body, body_size);
        ac_fuzz_ed25519_sign_fast(
            &key, g_signature_context, sizeof(g_signature_context), body, body_size, signature);

        trailer = (char *)document + body_size;
        memcpy(trailer, "signature ed25519 ", 18u);
        memcpy(trailer + 18, key_id, 16u);
        trailer[34] = ' ';
        for (index = 0; index < 64u; ++index) {
            trailer[35u + 2u * index] = hex_digits[signature[index] >> 4];
            trailer[36u + 2u * index] = hex_digits[signature[index] & 15u];
        }
        trailer[163] = '\n';
        /* The verifier sees our trailer as the last line only if the body
           ends with a newline and the document has no CR or NUL. */
        well_formed_trailer = body_size != 0 && body[body_size - 1u] == '\n' &&
                              memchr(body, '\r', body_size) == NULL &&
                              memchr(body, '\0', body_size) == NULL &&
                              document_size <= AC_MANIFEST_ENVELOPE_MAX_BYTES;
    } else {
        document_size = size - 1u;
        document = (uint8_t *)malloc(document_size == 0 ? 1u : document_size);
        AC_FUZZ_CHECK(document != NULL);
        if (document_size != 0) {
            memcpy(document, data + 1, document_size);
        }
    }

    memcpy(trusted[0], key.public_key, sizeof(trusted[0]));
    trust.public_keys = (const uint8_t (*)[AC_ED25519_PUBLIC_KEY_SIZE])trusted;
    trust.key_count = 1;
    trust.now_unix = AC_FUZZ_NOW;
    trust.minimum_sequence = AC_FUZZ_MINIMUM_SEQUENCE;

    status = ac_manifest_envelope_verify(
        document, document_size, &trust, &envelope, ac_fuzz_entry, &sink);
    ac_fuzz_check_envelope(status, &envelope, &sink, key_id);
    if (well_formed_trailer) {
        AC_FUZZ_CHECK(status != AC_MANIFEST_ENVELOPE_UNKNOWN_KEY);
        AC_FUZZ_CHECK(status != AC_MANIFEST_ENVELOPE_BAD_SIGNATURE);
    }

    /* An unrelated key never accepts the document. */
    memcpy(untrusted[0], g_other_public_key, sizeof(untrusted[0]));
    trust.public_keys = (const uint8_t (*)[AC_ED25519_PUBLIC_KEY_SIZE])untrusted;
    sink.delivered = 0;
    sink.stopped = false;
    status = ac_manifest_envelope_verify(
        document, document_size, &trust, &envelope, ac_fuzz_entry, &sink);
    AC_FUZZ_CHECK(status == AC_MANIFEST_ENVELOPE_MALFORMED ||
                  status == AC_MANIFEST_ENVELOPE_UNKNOWN_KEY ||
                  status == AC_MANIFEST_ENVELOPE_BAD_SIGNATURE);
    AC_FUZZ_CHECK(sink.delivered == 0 && !sink.stopped);

    /* Degenerate trust inputs are refused before any parsing. */
    trust.key_count = 0;
    AC_FUZZ_CHECK(ac_manifest_envelope_verify(
        document, document_size, &trust, &envelope, ac_fuzz_entry, &sink) ==
        AC_MANIFEST_ENVELOPE_MALFORMED);

    free(document);
    return 0;
}
