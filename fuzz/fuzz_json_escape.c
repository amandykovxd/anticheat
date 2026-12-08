/*
 * Fuzzes ac_json_escape, which writes process names, paths and PE strings
 * taken from hostile sources into every telemetry record.
 *
 * Input: byte 0 picks a truncated output capacity; the remaining bytes, up to
 * the first NUL, are the text to escape.
 *
 * Invariants:
 *  - with room for the worst case (6 bytes per input byte) escaping succeeds;
 *  - the output is a valid JSON string body: no raw control character, quote
 *    or backslash, only known escapes, and well-formed UTF-8;
 *  - decoding the output gives back the input with every ill-formed byte
 *    replaced by U+FFFD, compared against an independent UTF-8 reference;
 *  - a smaller buffer yields a NUL-terminated prefix of the full output that
 *    ends between two escapes, and reports completion exactly when the whole
 *    output fits.
 */

#include "fuzz_common.h"
#include "text.h"

#include <string.h>

static int ac_fuzz_hex_digit(uint8_t value)
{
    if (value >= '0' && value <= '9') {
        return value - '0';
    }
    if (value >= 'a' && value <= 'f') {
        return value - 'a' + 10;
    }
    return -1;
}

/*
 * Decodes a JSON string body produced by the escaper into raw bytes. Returns
 * false if it is not a well-formed body. \u escapes may only encode control
 * characters, DEL or U+FFFD, the only ones the escaper emits.
 */
static bool ac_fuzz_decode_json(
    const uint8_t *text,
    size_t length,
    uint8_t *decoded,
    size_t *decoded_length)
{
    size_t in = 0;
    size_t out = 0;

    while (in < length) {
        const uint8_t ch = text[in];

        if (ch == '\\') {
            uint8_t kind;

            if (in + 1u >= length) {
                return false;
            }
            kind = text[in + 1u];
            in += 2u;
            switch (kind) {
                case '"': decoded[out++] = '"'; break;
                case '\\': decoded[out++] = '\\'; break;
                case 'b': decoded[out++] = '\b'; break;
                case 'f': decoded[out++] = '\f'; break;
                case 'n': decoded[out++] = '\n'; break;
                case 'r': decoded[out++] = '\r'; break;
                case 't': decoded[out++] = '\t'; break;
                case 'u': {
                    unsigned int value = 0;
                    size_t digit;

                    if (in + 4u > length) {
                        return false;
                    }
                    for (digit = 0; digit < 4u; ++digit) {
                        const int nibble = ac_fuzz_hex_digit(text[in + digit]);
                        if (nibble < 0) {
                            return false;
                        }
                        value = (value << 4u) | (unsigned int)nibble;
                    }
                    in += 4u;
                    if (value == 0xfffdu) {
                        decoded[out++] = 0xefu;
                        decoded[out++] = 0xbfu;
                        decoded[out++] = 0xbdu;
                    } else if (value < 0x20u || value == 0x7fu) {
                        decoded[out++] = (uint8_t)value;
                    } else {
                        return false;
                    }
                    break;
                }
                default:
                    return false;
            }
            continue;
        }
        if (ch < 0x20u || ch == 0x7fu || ch == '"') {
            return false;
        }
        if (ch >= 0x80u) {
            const size_t sequence = ac_fuzz_utf8_sequence(text + in, length - in);

            if (sequence == 0) {
                return false;
            }
            memcpy(decoded + out, text + in, sequence);
            out += sequence;
            in += sequence;
            continue;
        }
        decoded[out++] = ch;
        ++in;
    }
    *decoded_length = out;
    return true;
}

/* The input with each byte that starts no well-formed sequence replaced by U+FFFD. */
static size_t ac_fuzz_sanitize(const uint8_t *text, size_t length, uint8_t *output)
{
    size_t in = 0;
    size_t out = 0;

    while (in < length) {
        const size_t sequence = ac_fuzz_utf8_sequence(text + in, length - in);

        if (sequence == 0) {
            output[out++] = 0xefu;
            output[out++] = 0xbfu;
            output[out++] = 0xbdu;
            ++in;
        } else {
            memcpy(output + out, text + in, sequence);
            out += sequence;
            in += sequence;
        }
    }
    return out;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char *input;
    char *full;
    char *partial;
    const char *terminator;
    uint8_t *decoded;
    uint8_t *expected;
    size_t input_length;
    size_t full_capacity;
    size_t full_length;
    size_t decoded_length = 0;
    size_t expected_length;
    size_t partial_capacity;
    size_t partial_length;
    bool complete;

    if (size == 0 || size > 64u * 1024u) {
        return 0;
    }

    input_length = size - 1u;
    input = (char *)malloc(input_length + 1u);
    AC_FUZZ_CHECK(input != NULL);
    memcpy(input, data + 1, input_length);
    input[input_length] = '\0';
    input_length = strlen(input);

    full_capacity = input_length * 6u + 1u;
    full = (char *)malloc(full_capacity);
    decoded = (uint8_t *)malloc(input_length * 3u + 1u);
    expected = (uint8_t *)malloc(input_length * 3u + 1u);
    AC_FUZZ_CHECK(full != NULL && decoded != NULL && expected != NULL);

    AC_FUZZ_CHECK(ac_json_escape(input, full, full_capacity));
    full_length = strlen(full);
    AC_FUZZ_CHECK(full_length < full_capacity);
    AC_FUZZ_CHECK(ac_fuzz_valid_utf8((const uint8_t *)full, full_length));
    AC_FUZZ_CHECK(ac_fuzz_decode_json(
        (const uint8_t *)full, full_length, decoded, &decoded_length));

    expected_length = ac_fuzz_sanitize((const uint8_t *)input, input_length, expected);
    AC_FUZZ_CHECK(decoded_length == expected_length);
    AC_FUZZ_CHECK(memcmp(decoded, expected, expected_length) == 0);

    /* Truncation: capacity 1 .. full_length + 1, chosen by byte 0. */
    partial_capacity = 1u + (size_t)data[0] % (full_length + 1u);
    if (data[0] == 0xffu) {
        partial_capacity = full_length + 1u;
    }
    partial = (char *)malloc(partial_capacity);
    AC_FUZZ_CHECK(partial != NULL);
    complete = ac_json_escape(input, partial, partial_capacity);
    terminator = (const char *)memchr(partial, '\0', partial_capacity);
    AC_FUZZ_CHECK(terminator != NULL);
    partial_length = (size_t)(terminator - partial);
    AC_FUZZ_CHECK(complete == (full_length < partial_capacity));
    AC_FUZZ_CHECK(memcmp(partial, full, partial_length) == 0);
    /* A prefix that ends mid-escape or mid-sequence would not decode. */
    AC_FUZZ_CHECK(ac_fuzz_decode_json(
        (const uint8_t *)partial, partial_length, decoded, &decoded_length));
    if (complete) {
        AC_FUZZ_CHECK(partial_length == full_length);
    }

    /* Degenerate arguments. */
    AC_FUZZ_CHECK(!ac_json_escape(input, partial, 0));
    AC_FUZZ_CHECK(ac_json_escape(NULL, partial, partial_capacity) && partial[0] == '\0');

    free(partial);
    free(expected);
    free(decoded);
    free(full);
    free(input);
    return 0;
}
