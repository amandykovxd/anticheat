#ifndef AC_FUZZ_COMMON_H
#define AC_FUZZ_COMMON_H

/*
 * Helpers shared by the libFuzzer harnesses in this directory. Nothing here
 * is linked into a shipped binary.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

/* An invariant violation is a finding: report it and abort so the fuzzer
   records the input. Sanitizers cover memory errors; this covers logic. */
#define AC_FUZZ_CHECK(expression)                                              \
    do {                                                                       \
        if (!(expression)) {                                                   \
            fprintf(                                                           \
                stderr,                                                        \
                "fuzz invariant failed at %s:%d: %s\n",                        \
                __FILE__,                                                      \
                __LINE__,                                                      \
                #expression);                                                  \
            abort();                                                           \
        }                                                                      \
    } while (0)

/* Consumes input bytes front to back; reads past the end yield zeros. */
typedef struct AcFuzzReader {
    const uint8_t *data;
    size_t size;
    size_t offset;
} AcFuzzReader;

static inline void ac_fuzz_reader_init(AcFuzzReader *reader, const uint8_t *data, size_t size)
{
    reader->data = data;
    reader->size = size;
    reader->offset = 0;
}

static inline bool ac_fuzz_reader_done(const AcFuzzReader *reader)
{
    return reader->offset >= reader->size;
}

static inline uint64_t ac_fuzz_read(AcFuzzReader *reader, unsigned int byte_count)
{
    uint64_t value = 0;
    unsigned int index;

    for (index = 0; index < byte_count; ++index) {
        uint8_t byte = 0;

        if (reader->offset < reader->size) {
            byte = reader->data[reader->offset++];
        }
        value |= (uint64_t)byte << (8u * index);
    }
    return value;
}

/*
 * Length of the well-formed UTF-8 sequence at text[0..length), or 0. Written
 * from the table of well-formed byte sequences (Unicode 15, table 3-7) rather
 * than by decoding, so it is independent of the decoders under test.
 */
static inline size_t ac_fuzz_utf8_sequence(const uint8_t *text, size_t length)
{
    uint8_t lead;
    uint8_t second_low = 0x80u;
    uint8_t second_high = 0xbfu;
    size_t needed;
    size_t index;

    if (length == 0) {
        return 0;
    }
    lead = text[0];
    if (lead <= 0x7fu) {
        return 1;
    }
    if (lead >= 0xc2u && lead <= 0xdfu) {
        needed = 2;
    } else if (lead == 0xe0u) {
        needed = 3;
        second_low = 0xa0u;
    } else if (lead == 0xedu) {
        needed = 3;
        second_high = 0x9fu;
    } else if ((lead >= 0xe1u && lead <= 0xecu) || lead == 0xeeu || lead == 0xefu) {
        needed = 3;
    } else if (lead == 0xf0u) {
        needed = 4;
        second_low = 0x90u;
    } else if (lead >= 0xf1u && lead <= 0xf3u) {
        needed = 4;
    } else if (lead == 0xf4u) {
        needed = 4;
        second_high = 0x8fu;
    } else {
        return 0;
    }
    if (length < needed || text[1] < second_low || text[1] > second_high) {
        return 0;
    }
    for (index = 2; index < needed; ++index) {
        if (text[index] < 0x80u || text[index] > 0xbfu) {
            return 0;
        }
    }
    return needed;
}

static inline bool ac_fuzz_valid_utf8(const uint8_t *text, size_t length)
{
    size_t offset = 0;

    while (offset < length) {
        const size_t sequence = ac_fuzz_utf8_sequence(text + offset, length - offset);

        if (sequence == 0) {
            return false;
        }
        offset += sequence;
    }
    return true;
}

#endif
