#if defined(_MSC_VER) && !defined(_CRT_SECURE_NO_WARNINGS)
#define _CRT_SECURE_NO_WARNINGS
#endif

#include "attestation_response.h"
#include "dedup.h"
#include "ed25519.h"
#include "jsonl_log.h"
#include "manifest_envelope.h"
#include "pe.h"
#include "ranges.h"
#include "schedule.h"
#include "sha256.h"
#include "text.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_failures = 0;

#define AC_CHECK(expression)                                                   \
    do {                                                                       \
        if (!(expression)) {                                                   \
            fprintf(                                                           \
                stderr,                                                        \
                "check failed at %s:%d: %s\n",                                 \
                __FILE__,                                                      \
                __LINE__,                                                      \
                #expression);                                                  \
            ++g_failures;                                                      \
        }                                                                      \
    } while (0)

static void test_sha256_vectors(void)
{
    static const char *const inputs[] = {
        "",
        "abc",
        "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
    };
    static const char *const expected[] = {
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    };
    size_t index;
    uint8_t digest[AC_SHA256_DIGEST_SIZE];
    char hex[AC_SHA256_HEX_SIZE];

    for (index = 0; index < sizeof(inputs) / sizeof(inputs[0]); ++index) {
        ac_sha256(inputs[index], strlen(inputs[index]), digest);
        ac_sha256_to_hex(digest, hex);
        AC_CHECK(strcmp(hex, expected[index]) == 0);
    }
}

static void test_sha256_streaming(void)
{
    static const char *const expected =
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0";
    AcSha256 context;
    uint8_t digest[AC_SHA256_DIGEST_SIZE];
    uint8_t chunk[1000];
    char hex[AC_SHA256_HEX_SIZE];
    unsigned int iteration;

    memset(chunk, 'a', sizeof(chunk));
    ac_sha256_init(&context);
    for (iteration = 0; iteration < 1000u; ++iteration) {
        ac_sha256_update(&context, chunk, sizeof(chunk));
    }
    ac_sha256_final(&context, digest);
    ac_sha256_to_hex(digest, hex);
    AC_CHECK(strcmp(hex, expected) == 0);

    ac_sha256_init(&context);
    ac_sha256_update(&context, "a", 1u);
    ac_sha256_update(&context, "b", 1u);
    ac_sha256_update(&context, "c", 1u);
    ac_sha256_final(&context, digest);
    ac_sha256_to_hex(digest, hex);
    AC_CHECK(strcmp(
                 hex,
                 "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);
}

static void test_json_escaping(void)
{
    char output[64];
    char small[8];

    AC_CHECK(ac_json_escape("C:\\Game\\line\n\"quoted\"", output, sizeof(output)));
    AC_CHECK(strcmp(output, "C:\\\\Game\\\\line\\n\\\"quoted\\\"") == 0);

    AC_CHECK(ac_json_escape("\x01\x1f", output, sizeof(output)));
    AC_CHECK(strcmp(output, "\\u0001\\u001f") == 0);

    AC_CHECK(!ac_json_escape("aaaaaaaaaaaaaaaa", small, sizeof(small)));
    AC_CHECK(strlen(small) < sizeof(small));

    AC_CHECK(ac_json_escape(NULL, output, sizeof(output)));
    AC_CHECK(output[0] == '\0');
}

static void test_json_escaping_utf8(void)
{
    char output[64];
    char small[8];

    /* Well-formed multi-byte sequences pass through unchanged. */
    AC_CHECK(ac_json_escape("\xc3\xa9\xe2\x82\xac\xf0\x9f\x98\x80", output, sizeof(output)));
    AC_CHECK(strcmp(output, "\xc3\xa9\xe2\x82\xac\xf0\x9f\x98\x80") == 0);

    /* Stray, truncated, overlong, surrogate and out-of-range bytes. */
    AC_CHECK(ac_json_escape("a\xff", output, sizeof(output)));
    AC_CHECK(strcmp(output, "a\\ufffd") == 0);
    AC_CHECK(ac_json_escape("\x80z", output, sizeof(output)));
    AC_CHECK(strcmp(output, "\\ufffdz") == 0);
    AC_CHECK(ac_json_escape("\xe2\x82", output, sizeof(output)));
    AC_CHECK(strcmp(output, "\\ufffd\\ufffd") == 0);
    AC_CHECK(ac_json_escape("\xc0\xaf", output, sizeof(output)));
    AC_CHECK(strcmp(output, "\\ufffd\\ufffd") == 0);
    AC_CHECK(ac_json_escape("\xed\xa0\x80", output, sizeof(output)));
    AC_CHECK(strcmp(output, "\\ufffd\\ufffd\\ufffd") == 0);
    AC_CHECK(ac_json_escape("\xf4\x90\x80\x80", output, sizeof(output)));
    AC_CHECK(strcmp(output, "\\ufffd\\ufffd\\ufffd\\ufffd") == 0);

    /* A PE section name a hostile module could choose. */
    AC_CHECK(ac_json_escape("a\"\x01\xff", output, sizeof(output)));
    AC_CHECK(strcmp(output, "a\\\"\\u0001\\ufffd") == 0);

    /* Never splits a sequence or a replacement when the output is short. */
    AC_CHECK(!ac_json_escape("abcde\xe2\x82\xac", small, sizeof(small)));
    AC_CHECK(strcmp(small, "abcde") == 0);
    AC_CHECK(!ac_json_escape("ab\xff", small, sizeof(small)));
    AC_CHECK(strcmp(small, "ab") == 0);
}

static void test_fnv1a(void)
{
    AC_CHECK(ac_fnv1a64("", 0) == 0xcbf29ce484222325ull);
    AC_CHECK(ac_fnv1a64("a", 1u) == 0xaf63dc4c8601ec8cull);
    AC_CHECK(ac_fnv1a64("foobar", 6u) == 0x85944171f73967e8ull);
    AC_CHECK(ac_fnv1a64_text_ci(AC_FNV1A64_OFFSET, "ABC") ==
             ac_fnv1a64_text_ci(AC_FNV1A64_OFFSET, "abc"));
    AC_CHECK(ac_fnv1a64_text(AC_FNV1A64_OFFSET, "ABC") !=
             ac_fnv1a64_text(AC_FNV1A64_OFFSET, "abc"));
}

static void test_range_index(void)
{
    AcRangeIndex index;

    ac_range_index_init(&index);
    AC_CHECK(!ac_range_index_contains(&index, 0x1000u, 0x10u));

    AC_CHECK(ac_range_index_add(&index, 0x10000000u, 0x10000u));
    AC_CHECK(ac_range_index_add(&index, 0x20000000u, 0x1000u));
    AC_CHECK(!ac_range_index_add(&index, 0x30000000u, 0));

    AC_CHECK(!ac_range_index_contains(&index, 0x10000000u, 0x1000u));
    ac_range_index_finalize(&index);

    AC_CHECK(ac_range_index_contains(&index, 0x10000000u, 0x1000u));
    AC_CHECK(ac_range_index_contains(&index, 0x1000f000u, 0x1000u));
    AC_CHECK(ac_range_index_contains(&index, 0x20000000u, 0x1000u));
    AC_CHECK(!ac_range_index_contains(&index, 0x0ffff000u, 0x2000u));
    AC_CHECK(!ac_range_index_contains(&index, 0x1000f000u, 0x2000u));
    AC_CHECK(!ac_range_index_contains(&index, 0x18000000u, 0x1000u));
    AC_CHECK(!ac_range_index_contains(&index, 0x10000000u, 0));

    ac_range_index_free(&index);
}

static void test_range_index_merges_overlaps(void)
{
    AcRangeIndex index;

    ac_range_index_init(&index);
    AC_CHECK(ac_range_index_add(&index, 0x2000u, 0x1000u));
    AC_CHECK(ac_range_index_add(&index, 0x1000u, 0x1800u));
    AC_CHECK(ac_range_index_add(&index, 0x1000u, 0x400u));
    ac_range_index_finalize(&index);

    AC_CHECK(index.count == 1u);
    AC_CHECK(index.items[0].base == 0x1000u);
    AC_CHECK(index.items[0].end == 0x3000u);
    AC_CHECK(ac_range_index_contains(&index, 0x1000u, 0x2000u));
    AC_CHECK(!ac_range_index_contains(&index, 0x1000u, 0x2001u));

    ac_range_index_free(&index);
}

static void test_range_index_many_entries(void)
{
    AcRangeIndex index;
    uintptr_t offset;

    ac_range_index_init(&index);
    for (offset = 0; offset < 5000u; ++offset) {
        AC_CHECK(ac_range_index_add(&index, 0x100000u + offset * 0x2000u, 0x1000u));
    }
    ac_range_index_finalize(&index);

    AC_CHECK(index.count == 5000u);
    AC_CHECK(ac_range_index_contains(&index, 0x100000u, 0x1000u));
    AC_CHECK(ac_range_index_contains(&index, 0x100000u + 4999u * 0x2000u, 0x1000u));
    AC_CHECK(!ac_range_index_contains(&index, 0x100000u + 0x1000u, 0x1000u));

    ac_range_index_free(&index);
}

static void test_range_index_rejects_wraparound(void)
{
    AcRangeIndex index;

    ac_range_index_init(&index);
    AC_CHECK(!ac_range_index_add(&index, UINTPTR_MAX - 0xfffu, 0x2000u));
    AC_CHECK(!ac_range_index_add(&index, UINTPTR_MAX, 1u));
    AC_CHECK(index.count == 0u);

    AC_CHECK(ac_range_index_add(&index, UINTPTR_MAX - 0xfffu, 0xfffu));
    ac_range_index_finalize(&index);
    AC_CHECK(ac_range_index_contains(&index, UINTPTR_MAX - 0xfffu, 0xfffu));
    AC_CHECK(!ac_range_index_contains(&index, UINTPTR_MAX - 0x10u, 0x100u));
    AC_CHECK(!ac_range_index_contains(&index, UINTPTR_MAX - 0x10u, SIZE_MAX));

    ac_range_index_free(&index);
}

static void test_dedup_suppresses_repeats(void)
{
    AcDedup dedup;
    AcDedupDecision decision;

    AC_CHECK(ac_dedup_init(&dedup, 64u, 1000u));

    ac_dedup_observe(&dedup, 0x1234u, 1u, 0u, &decision);
    AC_CHECK(decision.emit);
    AC_CHECK(decision.first_seen);
    AC_CHECK(decision.occurrences == 1u);

    ac_dedup_observe(&dedup, 0x1234u, 2u, 100u, &decision);
    AC_CHECK(!decision.emit);
    AC_CHECK(!decision.first_seen);
    AC_CHECK(decision.occurrences == 2u);
    AC_CHECK(decision.first_scan_id == 1u);

    ac_dedup_observe(&dedup, 0x1234u, 3u, 500u, &decision);
    AC_CHECK(!decision.emit);

    ac_dedup_observe(&dedup, 0x1234u, 4u, 1000u, &decision);
    AC_CHECK(decision.emit);
    AC_CHECK(decision.occurrences == 4u);
    AC_CHECK(decision.suppressed_since_last_emit == 2u);

    ac_dedup_observe(&dedup, 0x9999u, 5u, 1000u, &decision);
    AC_CHECK(decision.emit);
    AC_CHECK(decision.first_seen);

    AC_CHECK(dedup.suppressed_total == 2u);
    AC_CHECK(dedup.used == 2u);

    ac_dedup_free(&dedup);
}

static void test_dedup_never_repeats_with_zero_interval(void)
{
    AcDedup dedup;
    AcDedupDecision decision;

    AC_CHECK(ac_dedup_init(&dedup, 8u, 0u));

    ac_dedup_observe(&dedup, 7u, 1u, 0u, &decision);
    AC_CHECK(decision.emit);
    ac_dedup_observe(&dedup, 7u, 2u, 1000000u, &decision);
    AC_CHECK(!decision.emit);

    ac_dedup_free(&dedup);
}

static void test_dedup_fails_open_when_saturated(void)
{
    AcDedup dedup;
    AcDedupDecision decision;
    uint64_t fingerprint;
    size_t emitted = 0;

    AC_CHECK(ac_dedup_init(&dedup, 16u, 60000u));

    for (fingerprint = 1u; fingerprint <= 200u; ++fingerprint) {
        ac_dedup_observe(&dedup, fingerprint, 1u, 0u, &decision);
        if (decision.emit) {
            ++emitted;
        }
    }

    AC_CHECK(emitted == 200u);
    AC_CHECK(dedup.saturated_events > 0u);
    AC_CHECK(dedup.used <= dedup.capacity);

    ac_dedup_free(&dedup);
}

#define AC_TEST_PE_SIZE 0x800u
#define AC_TEST_PE_NT_OFFSET 0x40u
#define AC_TEST_PE_OPTIONAL_OFFSET 0x58u
#define AC_TEST_PE_TEXT_RAW 0x200u
#define AC_TEST_PE_TEXT_RVA 0x1000u
#define AC_TEST_PE_RDATA_RAW 0x400u
#define AC_TEST_PE_RDATA_RVA 0x2000u
#define AC_TEST_PE_RELOC_RAW 0x600u
#define AC_TEST_PE_RELOC_RVA 0x3000u
#define AC_TEST_PE_IAT_RVA 0x2100u
#define AC_TEST_PE_RELOC_TARGET 0x10u
#define AC_TEST_PE_IMAGE_BASE 0x140000000ull

static void ac_test_put16(uint8_t *buffer, size_t offset, uint16_t value)
{
    buffer[offset] = (uint8_t)value;
    buffer[offset + 1u] = (uint8_t)(value >> 8);
}

static void ac_test_put32(uint8_t *buffer, size_t offset, uint32_t value)
{
    buffer[offset] = (uint8_t)value;
    buffer[offset + 1u] = (uint8_t)(value >> 8);
    buffer[offset + 2u] = (uint8_t)(value >> 16);
    buffer[offset + 3u] = (uint8_t)(value >> 24);
}

static void ac_test_put64(uint8_t *buffer, size_t offset, uint64_t value)
{
    ac_test_put32(buffer, offset, (uint32_t)value);
    ac_test_put32(buffer, offset + 4u, (uint32_t)(value >> 32));
}

static uint64_t ac_test_get64(const uint8_t *buffer, size_t offset)
{
    uint64_t value = 0;
    unsigned int index;

    for (index = 0; index < 8u; ++index) {
        value |= (uint64_t)buffer[offset + index] << (8u * index);
    }
    return value;
}

static void ac_test_put_section(
    uint8_t *buffer,
    size_t offset,
    const char *name,
    uint32_t virtual_size,
    uint32_t virtual_address,
    uint32_t raw_size,
    uint32_t raw_offset,
    uint32_t characteristics)
{
    memset(buffer + offset, 0, 8u);
    memcpy(buffer + offset, name, strlen(name));
    ac_test_put32(buffer, offset + 8u, virtual_size);
    ac_test_put32(buffer, offset + 12u, virtual_address);
    ac_test_put32(buffer, offset + 16u, raw_size);
    ac_test_put32(buffer, offset + 20u, raw_offset);
    ac_test_put32(buffer, offset + 36u, characteristics);
}

/* Builds a minimal but structurally valid PE32+ image with one executable
   section, one import address table and one DIR64 base relocation. */
static void ac_test_build_pe(uint8_t *buffer)
{
    const size_t optional = AC_TEST_PE_OPTIONAL_OFFSET;
    const size_t directories = optional + 112u;
    const size_t sections = optional + 240u;
    unsigned int index;

    memset(buffer, 0, AC_TEST_PE_SIZE);

    ac_test_put16(buffer, 0, 0x5a4du);
    ac_test_put32(buffer, 0x3cu, AC_TEST_PE_NT_OFFSET);

    ac_test_put32(buffer, AC_TEST_PE_NT_OFFSET, 0x00004550u);
    ac_test_put16(buffer, AC_TEST_PE_NT_OFFSET + 4u, 0x8664u);
    ac_test_put16(buffer, AC_TEST_PE_NT_OFFSET + 6u, 3u);
    ac_test_put16(buffer, AC_TEST_PE_NT_OFFSET + 20u, 240u);

    ac_test_put16(buffer, optional, 0x020bu);
    ac_test_put32(buffer, optional + 16u, AC_TEST_PE_TEXT_RVA);
    ac_test_put64(buffer, optional + 24u, AC_TEST_PE_IMAGE_BASE);
    ac_test_put32(buffer, optional + 56u, 0x4000u);
    ac_test_put32(buffer, optional + 60u, 0x200u);
    ac_test_put32(buffer, optional + 108u, 16u);

    ac_test_put32(buffer, directories + 1u * 8u, AC_TEST_PE_RDATA_RVA);
    ac_test_put32(buffer, directories + 1u * 8u + 4u, 40u);
    ac_test_put32(buffer, directories + 5u * 8u, AC_TEST_PE_RELOC_RVA);
    ac_test_put32(buffer, directories + 5u * 8u + 4u, 12u);
    ac_test_put32(buffer, directories + 12u * 8u, AC_TEST_PE_IAT_RVA);
    ac_test_put32(buffer, directories + 12u * 8u + 4u, 16u);

    ac_test_put_section(
        buffer, sections, ".text",
        0x200u, AC_TEST_PE_TEXT_RVA, 0x200u, AC_TEST_PE_TEXT_RAW,
        AC_PE_SCN_CNT_CODE | AC_PE_SCN_MEM_EXECUTE);
    ac_test_put_section(
        buffer, sections + 40u, ".rdata",
        0x200u, AC_TEST_PE_RDATA_RVA, 0x200u, AC_TEST_PE_RDATA_RAW,
        0x40000040u);
    ac_test_put_section(
        buffer, sections + 80u, ".reloc",
        0x200u, AC_TEST_PE_RELOC_RVA, 0x200u, AC_TEST_PE_RELOC_RAW,
        0x42000040u);

    for (index = 0; index < 0x200u; ++index) {
        buffer[AC_TEST_PE_TEXT_RAW + index] = (uint8_t)(0x90u + (index & 0x0fu));
    }
    ac_test_put64(
        buffer,
        AC_TEST_PE_TEXT_RAW + AC_TEST_PE_RELOC_TARGET,
        AC_TEST_PE_IMAGE_BASE + AC_TEST_PE_TEXT_RVA);

    /* Import descriptor followed by the terminating zero descriptor. */
    ac_test_put32(buffer, AC_TEST_PE_RDATA_RAW + 12u, AC_TEST_PE_RDATA_RVA + 0x80u);
    ac_test_put32(buffer, AC_TEST_PE_RDATA_RAW + 16u, AC_TEST_PE_IAT_RVA);

    ac_test_put64(buffer, AC_TEST_PE_RDATA_RAW + 0x100u, 0x7ff800001234ull);
    ac_test_put64(buffer, AC_TEST_PE_RDATA_RAW + 0x108u, 0x7ff800005678ull);

    ac_test_put32(buffer, AC_TEST_PE_RELOC_RAW, AC_TEST_PE_TEXT_RVA);
    ac_test_put32(buffer, AC_TEST_PE_RELOC_RAW + 4u, 12u);
    ac_test_put16(buffer, AC_TEST_PE_RELOC_RAW + 8u, (uint16_t)((10u << 12) | AC_TEST_PE_RELOC_TARGET));
    ac_test_put16(buffer, AC_TEST_PE_RELOC_RAW + 10u, 0);
}

static void test_pe_parses_valid_image(void)
{
    uint8_t buffer[AC_TEST_PE_SIZE];
    AcPeImage image;
    const AcPeSection *section;
    uint32_t offset = 0;

    ac_test_build_pe(buffer);
    AC_CHECK(ac_pe_parse(buffer, sizeof(buffer), &image) == AC_PE_OK);
    AC_CHECK(image.is_64bit);
    AC_CHECK(image.machine == 0x8664u);
    AC_CHECK(image.section_count == 3u);
    AC_CHECK(image.image_base == AC_TEST_PE_IMAGE_BASE);
    AC_CHECK(image.size_of_image == 0x4000u);
    AC_CHECK(image.entry_point == AC_TEST_PE_TEXT_RVA);
    AC_CHECK(image.directories[AC_PE_DIRECTORY_IAT].rva == AC_TEST_PE_IAT_RVA);

    section = ac_pe_find_section_by_rva(&image, AC_TEST_PE_TEXT_RVA + 0x20u);
    AC_CHECK(section != NULL);
    if (section != NULL) {
        AC_CHECK(strcmp(section->name, ".text") == 0);
        AC_CHECK(ac_pe_section_is_executable(section));
    }

    section = ac_pe_find_section_by_rva(&image, AC_TEST_PE_RDATA_RVA);
    AC_CHECK(section != NULL);
    if (section != NULL) {
        AC_CHECK(!ac_pe_section_is_executable(section));
    }

    AC_CHECK(ac_pe_find_section_by_rva(&image, 0x9000u) == NULL);

    AC_CHECK(ac_pe_rva_to_offset(&image, AC_TEST_PE_TEXT_RVA + 0x10u, &offset));
    AC_CHECK(offset == AC_TEST_PE_TEXT_RAW + 0x10u);
    AC_CHECK(!ac_pe_rva_to_offset(&image, 0x9000u, &offset));
}

static void test_pe_materializes_and_rebases_section(void)
{
    uint8_t buffer[AC_TEST_PE_SIZE];
    uint8_t section_image[0x200];
    AcPeImage image;
    AcPeMask mask;
    const AcPeSection *text;
    const int64_t delta = 0x1000000;

    ac_test_build_pe(buffer);
    AC_CHECK(ac_pe_parse(buffer, sizeof(buffer), &image) == AC_PE_OK);

    text = ac_pe_find_section_by_rva(&image, AC_TEST_PE_TEXT_RVA);
    AC_CHECK(text != NULL);
    if (text == NULL) {
        return;
    }

    AC_CHECK(ac_pe_materialize_section(&image, text, section_image, sizeof(section_image)) == AC_PE_OK);
    AC_CHECK(memcmp(section_image, buffer + AC_TEST_PE_TEXT_RAW, sizeof(section_image)) == 0);
    AC_CHECK(ac_test_get64(section_image, AC_TEST_PE_RELOC_TARGET) ==
             AC_TEST_PE_IMAGE_BASE + AC_TEST_PE_TEXT_RVA);

    ac_pe_mask_init(&mask);
    AC_CHECK(ac_pe_apply_relocations(&image, text, section_image, delta, &mask) == AC_PE_OK);
    AC_CHECK(ac_test_get64(section_image, AC_TEST_PE_RELOC_TARGET) ==
             AC_TEST_PE_IMAGE_BASE + AC_TEST_PE_TEXT_RVA + (uint64_t)delta);
    AC_CHECK(section_image[0] == 0x90u);

    /* A zero delta must leave the section untouched. */
    AC_CHECK(ac_pe_materialize_section(&image, text, section_image, sizeof(section_image)) == AC_PE_OK);
    AC_CHECK(ac_pe_apply_relocations(&image, text, section_image, 0, &mask) == AC_PE_OK);
    AC_CHECK(memcmp(section_image, buffer + AC_TEST_PE_TEXT_RAW, sizeof(section_image)) == 0);

    ac_pe_mask_free(&mask);
}

static void test_pe_masks_import_tables(void)
{
    uint8_t buffer[AC_TEST_PE_SIZE];
    uint8_t window[32];
    AcPeImage image;
    AcPeMask mask;

    ac_test_build_pe(buffer);
    AC_CHECK(ac_pe_parse(buffer, sizeof(buffer), &image) == AC_PE_OK);

    ac_pe_mask_init(&mask);
    AC_CHECK(ac_pe_mask_import_tables(&image, &mask) == AC_PE_OK);
    ac_pe_mask_finalize(&mask);

    AC_CHECK(ac_pe_mask_covers(&mask, AC_TEST_PE_IAT_RVA));
    AC_CHECK(ac_pe_mask_covers(&mask, AC_TEST_PE_IAT_RVA + 15u));
    AC_CHECK(!ac_pe_mask_covers(&mask, AC_TEST_PE_IAT_RVA + 16u));
    AC_CHECK(!ac_pe_mask_covers(&mask, AC_TEST_PE_TEXT_RVA));

    memset(window, 0xabu, sizeof(window));
    ac_pe_mask_zero(&mask, window, AC_TEST_PE_IAT_RVA - 8u, sizeof(window));
    AC_CHECK(window[0] == 0xabu);
    AC_CHECK(window[7] == 0xabu);
    AC_CHECK(window[8] == 0x00u);
    AC_CHECK(window[23] == 0x00u);
    AC_CHECK(window[24] == 0xabu);

    ac_pe_mask_free(&mask);
}

static bool ac_test_count_iat_slot(void *user, uint32_t slot_rva, bool delay_load)
{
    unsigned int *counter = (unsigned int *)user;

    (void)delay_load;
    if (slot_rva < AC_TEST_PE_IAT_RVA) {
        return false;
    }
    ++(*counter);
    return true;
}

static void test_pe_enumerates_iat_slots(void)
{
    uint8_t buffer[AC_TEST_PE_SIZE];
    AcPeImage image;
    unsigned int slots = 0;
    uint32_t table_rva = 0;
    uint32_t count = 0;

    ac_test_build_pe(buffer);
    AC_CHECK(ac_pe_parse(buffer, sizeof(buffer), &image) == AC_PE_OK);
    AC_CHECK(ac_pe_for_each_iat_slot(&image, ac_test_count_iat_slot, &slots) == AC_PE_OK);
    AC_CHECK(slots == 2u);

    AC_CHECK(ac_pe_export_functions(&image, &table_rva, &count) == AC_PE_OK);
    AC_CHECK(table_rva == 0);
    AC_CHECK(count == 0);
}

/* Every prefix of a valid image, and a set of corrupted headers, must be
   rejected without reading outside the supplied buffer. Run under ASan this
   is the bounds proof required by the acceptance criteria. */
static void test_pe_rejects_malformed_input_without_overrun(void)
{
    uint8_t buffer[AC_TEST_PE_SIZE];
    AcPeImage image;
    size_t length;
    size_t position;

    ac_test_build_pe(buffer);

    for (length = 0; length < sizeof(buffer); ++length) {
        uint8_t *prefix = (uint8_t *)malloc(length == 0 ? 1u : length);

        AC_CHECK(prefix != NULL);
        if (prefix == NULL) {
            return;
        }
        if (length > 0) {
            memcpy(prefix, buffer, length);
        }

        if (ac_pe_parse(prefix, length, &image) == AC_PE_OK) {
            AcPeMask mask;
            uint16_t index;

            ac_pe_mask_init(&mask);
            (void)ac_pe_mask_import_tables(&image, &mask);
            for (index = 0; index < image.section_count; ++index) {
                uint8_t scratch[0x200];
                const AcPeSection *section = &image.sections[index];

                if (section->virtual_size <= sizeof(scratch)) {
                    if (ac_pe_materialize_section(
                            &image, section, scratch, sizeof(scratch)) == AC_PE_OK) {
                        (void)ac_pe_apply_relocations(&image, section, scratch, 0x1000, &mask);
                    }
                }
            }
            ac_pe_mask_free(&mask);
        }
        free(prefix);
    }

    for (position = 0; position < 0x200u; ++position) {
        uint8_t corrupted[AC_TEST_PE_SIZE];
        AcPeMask mask;

        ac_test_build_pe(corrupted);
        corrupted[position] = (uint8_t)(corrupted[position] ^ 0xffu);

        ac_pe_mask_init(&mask);
        if (ac_pe_parse(corrupted, sizeof(corrupted), &image) == AC_PE_OK) {
            uint8_t scratch[0x200];
            uint16_t index;

            (void)ac_pe_mask_import_tables(&image, &mask);
            for (index = 0; index < image.section_count; ++index) {
                const AcPeSection *section = &image.sections[index];

                if (section->virtual_size <= sizeof(scratch) &&
                    ac_pe_materialize_section(
                        &image, section, scratch, sizeof(scratch)) == AC_PE_OK) {
                    (void)ac_pe_apply_relocations(&image, section, scratch, -0x2000, &mask);
                }
            }
        }
        ac_pe_mask_free(&mask);
    }

    AC_CHECK(ac_pe_parse(NULL, 0, &image) == AC_PE_ERR_TRUNCATED);
    AC_CHECK(ac_pe_parse(buffer, 4u, &image) == AC_PE_ERR_TRUNCATED);
}

static void test_pe_rejects_non_pe_and_unsupported(void)
{
    uint8_t buffer[AC_TEST_PE_SIZE];
    AcPeImage image;

    ac_test_build_pe(buffer);
    buffer[0] = 'X';
    AC_CHECK(ac_pe_parse(buffer, sizeof(buffer), &image) == AC_PE_ERR_NOT_PE);

    ac_test_build_pe(buffer);
    ac_test_put32(buffer, AC_TEST_PE_NT_OFFSET, 0x12345678u);
    AC_CHECK(ac_pe_parse(buffer, sizeof(buffer), &image) == AC_PE_ERR_NOT_PE);

    ac_test_build_pe(buffer);
    ac_test_put16(buffer, AC_TEST_PE_OPTIONAL_OFFSET, 0x0107u);
    AC_CHECK(ac_pe_parse(buffer, sizeof(buffer), &image) == AC_PE_ERR_UNSUPPORTED);

    ac_test_build_pe(buffer);
    ac_test_put16(buffer, AC_TEST_PE_NT_OFFSET + 6u, 0);
    AC_CHECK(ac_pe_parse(buffer, sizeof(buffer), &image) == AC_PE_ERR_UNSUPPORTED);

    ac_test_build_pe(buffer);
    ac_test_put16(buffer, AC_TEST_PE_NT_OFFSET + 6u, 4096u);
    AC_CHECK(ac_pe_parse(buffer, sizeof(buffer), &image) == AC_PE_ERR_UNSUPPORTED);

    ac_test_build_pe(buffer);
    ac_test_put32(buffer, 0x3cu, 0x7ffffff0u);
    AC_CHECK(ac_pe_parse(buffer, sizeof(buffer), &image) == AC_PE_ERR_TRUNCATED);
}

static void test_pe_relocation_block_loop_is_bounded(void)
{
    uint8_t buffer[AC_TEST_PE_SIZE];
    uint8_t section_image[0x200];
    AcPeImage image;
    AcPeMask mask;
    const AcPeSection *text;

    /* A zero-length relocation block must not loop forever. */
    ac_test_build_pe(buffer);
    ac_test_put32(buffer, AC_TEST_PE_RELOC_RAW + 4u, 0);
    AC_CHECK(ac_pe_parse(buffer, sizeof(buffer), &image) == AC_PE_OK);
    text = ac_pe_find_section_by_rva(&image, AC_TEST_PE_TEXT_RVA);
    AC_CHECK(text != NULL);
    if (text == NULL) {
        return;
    }

    ac_pe_mask_init(&mask);
    AC_CHECK(ac_pe_materialize_section(&image, text, section_image, sizeof(section_image)) == AC_PE_OK);
    AC_CHECK(ac_pe_apply_relocations(&image, text, section_image, 0x1000, &mask) ==
             AC_PE_ERR_MALFORMED);

    /* An unknown relocation type must be masked rather than applied. */
    ac_pe_mask_clear(&mask);
    ac_test_build_pe(buffer);
    ac_test_put16(
        buffer,
        AC_TEST_PE_RELOC_RAW + 8u,
        (uint16_t)((7u << 12) | AC_TEST_PE_RELOC_TARGET));
    AC_CHECK(ac_pe_parse(buffer, sizeof(buffer), &image) == AC_PE_OK);
    text = ac_pe_find_section_by_rva(&image, AC_TEST_PE_TEXT_RVA);
    AC_CHECK(text != NULL);
    if (text != NULL) {
        AC_CHECK(ac_pe_materialize_section(&image, text, section_image, sizeof(section_image)) == AC_PE_OK);
        AC_CHECK(ac_pe_apply_relocations(&image, text, section_image, 0x1000, &mask) == AC_PE_OK);
        ac_pe_mask_finalize(&mask);
        AC_CHECK(ac_pe_mask_covers(&mask, AC_TEST_PE_TEXT_RVA + AC_TEST_PE_RELOC_TARGET));
        AC_CHECK(ac_test_get64(section_image, AC_TEST_PE_RELOC_TARGET) ==
                 AC_TEST_PE_IMAGE_BASE + AC_TEST_PE_TEXT_RVA);
    }

    ac_pe_mask_free(&mask);
}

/* ------------------------------------------------------------------------
 * Runtime metadata, range reconstruction and hot-patch contract, tested
 * against the compatibility fixtures that tests/fixtures/pe/
 * generate_pe_fixtures.py writes into the build tree.
 * ------------------------------------------------------------------------ */

/* The generated fixtures are a few KiB; anything larger is not one of them. */
#define AC_TEST_MAX_FIXTURE_BYTES (1u << 20)

typedef struct AcTestFixture {
    uint8_t *data;
    size_t size;
} AcTestFixture;

static bool ac_test_load_fixture(const char *name, AcTestFixture *fixture)
{
    char path[1024];
    FILE *file;
    long length;

    fixture->data = NULL;
    fixture->size = 0;
    (void)snprintf(path, sizeof(path), "%s/%s", AC_TEST_PE_FIXTURE_DIR, name);
    file = fopen(path, "rb");
    if (file == NULL) {
        fprintf(stderr, "cannot open fixture %s\n", path);
        return false;
    }
    if (fseek(file, 0, SEEK_END) != 0 || (length = ftell(file)) <= 0 ||
        length > (long)AC_TEST_MAX_FIXTURE_BYTES ||
        fseek(file, 0, SEEK_SET) != 0) {
        (void)fclose(file);
        return false;
    }
    fixture->data = (uint8_t *)malloc((size_t)length);
    if (fixture->data == NULL ||
        fread(fixture->data, 1u, (size_t)length, file) != (size_t)length) {
        free(fixture->data);
        fixture->data = NULL;
        (void)fclose(file);
        return false;
    }
    (void)fclose(file);
    fixture->size = (size_t)length;
    return true;
}

static const AcPeControlTable *ac_test_find_table(
    const AcPeRuntimeMetadata *metadata,
    AcPeTableKind kind)
{
    uint32_t index;

    for (index = 0; index < metadata->table_count; ++index) {
        if (metadata->tables[index].kind == kind) {
            return &metadata->tables[index];
        }
    }
    return NULL;
}

static const AcPeLoaderSlot *ac_test_find_slot(
    const AcPeRuntimeMetadata *metadata,
    AcPeSlotKind kind)
{
    uint32_t index;

    for (index = 0; index < metadata->slot_count; ++index) {
        if (metadata->slots[index].kind == kind) {
            return &metadata->slots[index];
        }
    }
    return NULL;
}

static void ac_test_check_table(
    const AcPeRuntimeMetadata *metadata,
    AcPeTableKind kind,
    uint32_t rva,
    uint32_t entry_size,
    uint32_t entry_count)
{
    const AcPeControlTable *table = ac_test_find_table(metadata, kind);

    AC_CHECK(table != NULL);
    if (table == NULL) {
        fprintf(stderr, "missing table %s\n", ac_pe_table_name(kind));
        return;
    }
    AC_CHECK(table->rva == rva);
    AC_CHECK(table->entry_size == entry_size);
    AC_CHECK(table->entry_count == entry_count);
    AC_CHECK(table->validated_entries == entry_count);
    AC_CHECK(table->invalid_entries == 0);
}

static void ac_test_check_slot(
    const AcPeRuntimeMetadata *metadata,
    AcPeSlotKind kind,
    uint32_t rva,
    uint32_t width,
    bool function_pointer)
{
    const AcPeLoaderSlot *slot = ac_test_find_slot(metadata, kind);

    AC_CHECK(slot != NULL);
    if (slot == NULL) {
        fprintf(stderr, "missing slot %s\n", ac_pe_slot_name(kind));
        return;
    }
    AC_CHECK(slot->rva == rva);
    AC_CHECK(slot->width == width);
    AC_CHECK(slot->function_pointer == function_pointer);
}

/* Structural invariants that must hold for any input, hostile or not. */
static void ac_test_check_metadata_bounds(
    const AcPeImage *image,
    const AcPeRuntimeMetadata *metadata)
{
    uint32_t index;

    AC_CHECK(metadata->table_count <= AC_PE_MAX_CONTROL_TABLES);
    AC_CHECK(metadata->slot_count <= AC_PE_MAX_LOADER_SLOTS);
    for (index = 0; index < metadata->table_count && index < AC_PE_MAX_CONTROL_TABLES; ++index) {
        const AcPeControlTable *table = &metadata->tables[index];

        AC_CHECK(table->size != 0);
        AC_CHECK((uint64_t)table->rva + table->size <= image->size_of_image);
        AC_CHECK(table->invalid_entries <= table->validated_entries);
        AC_CHECK(table->validated_entries <= AC_PE_MAX_VALIDATED_ENTRIES);
    }
    for (index = 0; index < metadata->slot_count && index < AC_PE_MAX_LOADER_SLOTS; ++index) {
        const AcPeLoaderSlot *slot = &metadata->slots[index];

        AC_CHECK((uint64_t)slot->rva + slot->width <= image->size_of_image);
    }
}

#include "pe_fixtures.h"

static void test_pe_metadata_msvc_x64(void)
{
    AcTestFixture fixture;
    AcPeImage image;
    AcPeRuntimeMetadata metadata;

    AC_CHECK(ac_test_load_fixture(AC_FX_X64_FILE, &fixture));
    if (fixture.data == NULL) {
        return;
    }
    AC_CHECK(fixture.size == AC_FX_X64_FILE_SIZE);
    AC_CHECK(ac_pe_parse(fixture.data, fixture.size, &image) == AC_PE_OK);
    AC_CHECK(ac_pe_parse_runtime_metadata(&image, &metadata) == AC_PE_OK);

    AC_CHECK(metadata.load_config_status == AC_PE_OK);
    AC_CHECK(metadata.tls_status == AC_PE_OK);
    AC_CHECK(metadata.exception_status == AC_PE_OK);
    AC_CHECK(metadata.load_config_present);
    AC_CHECK(metadata.tls_present);
    AC_CHECK(metadata.exception_present);
    AC_CHECK(metadata.load_config_size == 320u);
    AC_CHECK(metadata.guard_flags == AC_FX_X64_GUARD_FLAGS);
    AC_CHECK(!metadata.dynamic_value_relocations);
    AC_CHECK(!metadata.hotpatch_table);

    AC_CHECK(metadata.table_count == 5u);
    ac_test_check_table(&metadata, AC_PE_TABLE_EXCEPTION, AC_FX_X64_PDATA_RVA, 12u, 3u);
    ac_test_check_table(&metadata, AC_PE_TABLE_CFG_FUNCTIONS, AC_FX_X64_CFG_TABLE_RVA, 5u, 4u);
    ac_test_check_table(&metadata, AC_PE_TABLE_CFG_LONGJUMP, AC_FX_X64_LONGJUMP_TABLE_RVA, 5u, 1u);
    ac_test_check_table(&metadata, AC_PE_TABLE_EH_CONTINUATION, AC_FX_X64_EHCONT_TABLE_RVA, 5u, 1u);
    ac_test_check_table(&metadata, AC_PE_TABLE_TLS_CALLBACKS, AC_FX_X64_TLS_CALLBACKS_RVA, 8u, 1u);
    AC_CHECK(ac_test_find_table(&metadata, AC_PE_TABLE_SAFESEH) == NULL);
    {
        const AcPeControlTable *tls = ac_test_find_table(&metadata, AC_PE_TABLE_TLS_CALLBACKS);

        /* One callback plus the null terminator. */
        AC_CHECK(tls != NULL && tls->size == 16u);
    }

    AC_CHECK(metadata.slot_count == 4u);
    ac_test_check_slot(&metadata, AC_PE_SLOT_SECURITY_COOKIE, AC_FX_X64_SECURITY_COOKIE_RVA, 8u, false);
    ac_test_check_slot(&metadata, AC_PE_SLOT_GUARD_CHECK, AC_FX_X64_GUARD_CHECK_SLOT_RVA, 8u, true);
    ac_test_check_slot(&metadata, AC_PE_SLOT_GUARD_DISPATCH, AC_FX_X64_GUARD_DISPATCH_SLOT_RVA, 8u, true);
    ac_test_check_slot(&metadata, AC_PE_SLOT_TLS_INDEX, AC_FX_X64_TLS_INDEX_RVA, 4u, false);
    ac_test_check_metadata_bounds(&image, &metadata);

    AC_CHECK(strcmp(ac_pe_table_name(AC_PE_TABLE_CFG_FUNCTIONS), "cfg_function_table") == 0);
    AC_CHECK(strcmp(ac_pe_slot_name(AC_PE_SLOT_GUARD_CHECK), "guard_check_icall") == 0);
    AC_CHECK(strcmp(ac_pe_table_name(AC_PE_TABLE_NONE), "none") == 0);
    AC_CHECK(strcmp(ac_pe_slot_name(AC_PE_SLOT_NONE), "none") == 0);
    AC_CHECK(ac_pe_parse_runtime_metadata(NULL, &metadata) == AC_PE_ERR_MALFORMED);
    AC_CHECK(ac_pe_parse_runtime_metadata(&image, NULL) == AC_PE_ERR_MALFORMED);

    free(fixture.data);
}

static void test_pe_metadata_msvc_x86(void)
{
    AcTestFixture fixture;
    AcPeImage image;
    AcPeRuntimeMetadata metadata;

    AC_CHECK(ac_test_load_fixture(AC_FX_X86_FILE, &fixture));
    if (fixture.data == NULL) {
        return;
    }
    AC_CHECK(ac_pe_parse(fixture.data, fixture.size, &image) == AC_PE_OK);
    AC_CHECK(!image.is_64bit);
    AC_CHECK(ac_pe_parse_runtime_metadata(&image, &metadata) == AC_PE_OK);

    AC_CHECK(metadata.load_config_status == AC_PE_OK);
    AC_CHECK(metadata.load_config_present);
    AC_CHECK(!metadata.tls_present);
    AC_CHECK(!metadata.exception_present);
    AC_CHECK(metadata.table_count == 2u);
    ac_test_check_table(&metadata, AC_PE_TABLE_SAFESEH, AC_FX_X86_SAFESEH_RVA, 4u, 2u);
    ac_test_check_table(&metadata, AC_PE_TABLE_CFG_FUNCTIONS, AC_FX_X86_CFG_TABLE_RVA, 4u, 3u);
    AC_CHECK(metadata.slot_count == 2u);
    ac_test_check_slot(&metadata, AC_PE_SLOT_SECURITY_COOKIE, AC_FX_X86_SECURITY_COOKIE_RVA, 4u, false);
    ac_test_check_slot(&metadata, AC_PE_SLOT_GUARD_CHECK, AC_FX_X86_GUARD_CHECK_SLOT_RVA, 4u, true);
    ac_test_check_metadata_bounds(&image, &metadata);

    free(fixture.data);
}

static void test_pe_metadata_mingw_tls(void)
{
    AcTestFixture fixture;
    AcPeImage image;
    AcPeRuntimeMetadata metadata;

    AC_CHECK(ac_test_load_fixture(AC_FX_MINGW_FILE, &fixture));
    if (fixture.data == NULL) {
        return;
    }
    AC_CHECK(ac_pe_parse(fixture.data, fixture.size, &image) == AC_PE_OK);
    AC_CHECK(ac_pe_parse_runtime_metadata(&image, &metadata) == AC_PE_OK);

    AC_CHECK(!metadata.load_config_present);
    AC_CHECK(metadata.load_config_status == AC_PE_OK);
    AC_CHECK(metadata.tls_status == AC_PE_OK);
    AC_CHECK(metadata.table_count == 2u);
    ac_test_check_table(&metadata, AC_PE_TABLE_TLS_CALLBACKS, AC_FX_MINGW_TLS_CALLBACKS_RVA, 8u, 2u);
    ac_test_check_table(&metadata, AC_PE_TABLE_EXCEPTION, AC_FX_MINGW_PDATA_RVA, 12u, 2u);
    AC_CHECK(metadata.slot_count == 1u);
    ac_test_check_slot(&metadata, AC_PE_SLOT_TLS_INDEX, AC_FX_MINGW_TLS_INDEX_RVA, 4u, false);

    free(fixture.data);
}

static void ac_test_metadata_sweep(const uint8_t *original, size_t size, size_t start, size_t end)
{
    uint8_t *copy;
    size_t position;
    AcPeImage image;
    AcPeRuntimeMetadata metadata;

    if (size == 0 || size > AC_TEST_MAX_FIXTURE_BYTES) {
        AC_CHECK(false);
        return;
    }
    copy = (uint8_t *)malloc(size);
    AC_CHECK(copy != NULL);
    if (copy == NULL) {
        return;
    }
    for (position = start; position < end && position < size; ++position) {
        static const uint8_t values[] = {0x00u, 0xffu, 0x80u, 0x7fu};
        size_t value;

        for (value = 0; value < sizeof(values); ++value) {
            memcpy(copy, original, size);
            copy[position] = values[value];
            if (ac_pe_parse(copy, size, &image) == AC_PE_OK) {
                AC_CHECK(ac_pe_parse_runtime_metadata(&image, &metadata) == AC_PE_OK);
                ac_test_check_metadata_bounds(&image, &metadata);
            }
        }
    }
    free(copy);
}

static void test_pe_metadata_hostile(void)
{
    AcTestFixture fixture;
    AcPeImage image;
    AcPeRuntimeMetadata metadata;
    size_t length;

    AC_CHECK(ac_test_load_fixture(AC_FX_HOSTILE_FILE, &fixture));
    if (fixture.data == NULL) {
        return;
    }
    AC_CHECK(ac_pe_parse(fixture.data, fixture.size, &image) == AC_PE_OK);
    AC_CHECK(ac_pe_parse_runtime_metadata(&image, &metadata) == AC_PE_OK);
    AC_CHECK(metadata.load_config_status == AC_PE_ERR_MALFORMED);
    AC_CHECK(metadata.tls_status == AC_PE_ERR_MALFORMED);
    AC_CHECK(metadata.exception_status == AC_PE_ERR_MALFORMED);
    AC_CHECK(metadata.table_count == 0);
    AC_CHECK(metadata.slot_count == 0);
    AC_CHECK(!metadata.dynamic_value_relocations);
    free(fixture.data);

    AC_CHECK(ac_test_load_fixture(AC_FX_X64_FILE, &fixture));
    if (fixture.data == NULL) {
        return;
    }

    /* CFG count that overflows SizeOfImage: only the load config is lost. */
    ac_test_put64(fixture.data, AC_FX_X64_LOAD_CONFIG_RAW + 136u, 0x4000000000000000ull);
    AC_CHECK(ac_pe_parse(fixture.data, fixture.size, &image) == AC_PE_OK);
    AC_CHECK(ac_pe_parse_runtime_metadata(&image, &metadata) == AC_PE_OK);
    AC_CHECK(metadata.load_config_status == AC_PE_ERR_MALFORMED);
    AC_CHECK(metadata.tls_status == AC_PE_OK);
    AC_CHECK(metadata.exception_status == AC_PE_OK);
    AC_CHECK(metadata.table_count == 2u);
    AC_CHECK(ac_test_find_slot(&metadata, AC_PE_SLOT_GUARD_CHECK) == NULL);
    AC_CHECK(ac_test_find_slot(&metadata, AC_PE_SLOT_TLS_INDEX) != NULL);
    ac_test_put64(fixture.data, AC_FX_X64_LOAD_CONFIG_RAW + 136u, 4u);

    /* A Size field too small to describe anything. */
    ac_test_put32(fixture.data, AC_FX_X64_LOAD_CONFIG_RAW, 4u);
    AC_CHECK(ac_pe_parse(fixture.data, fixture.size, &image) == AC_PE_OK);
    AC_CHECK(ac_pe_parse_runtime_metadata(&image, &metadata) == AC_PE_OK);
    AC_CHECK(metadata.load_config_status == AC_PE_ERR_MALFORMED);

    /* A short (Windows 7 era) structure: fields past Size are not read. */
    ac_test_put32(fixture.data, AC_FX_X64_LOAD_CONFIG_RAW, 112u);
    AC_CHECK(ac_pe_parse(fixture.data, fixture.size, &image) == AC_PE_OK);
    AC_CHECK(ac_pe_parse_runtime_metadata(&image, &metadata) == AC_PE_OK);
    AC_CHECK(metadata.load_config_status == AC_PE_OK);
    AC_CHECK(ac_test_find_slot(&metadata, AC_PE_SLOT_SECURITY_COOKIE) != NULL);
    AC_CHECK(ac_test_find_slot(&metadata, AC_PE_SLOT_GUARD_CHECK) == NULL);
    AC_CHECK(ac_test_find_table(&metadata, AC_PE_TABLE_CFG_FUNCTIONS) == NULL);
    AC_CHECK(metadata.guard_flags == 0);
    ac_test_put32(fixture.data, AC_FX_X64_LOAD_CONFIG_RAW, 320u);

    /* Guard check slot below the image base. */
    ac_test_put64(fixture.data, AC_FX_X64_LOAD_CONFIG_RAW + 112u, 0x1000u);
    AC_CHECK(ac_pe_parse(fixture.data, fixture.size, &image) == AC_PE_OK);
    AC_CHECK(ac_pe_parse_runtime_metadata(&image, &metadata) == AC_PE_OK);
    AC_CHECK(metadata.load_config_status == AC_PE_ERR_MALFORMED);
    ac_test_put64(
        fixture.data,
        AC_FX_X64_LOAD_CONFIG_RAW + 112u,
        AC_FX_X64_IMAGE_BASE + AC_FX_X64_GUARD_CHECK_SLOT_RVA);

    /* A TLS callback that points into data is counted, not trusted. */
    ac_test_put64(
        fixture.data,
        AC_FX_X64_TLS_CALLBACKS_RAW,
        AC_FX_X64_IMAGE_BASE + AC_FX_X64_CFG_TABLE_RVA);
    AC_CHECK(ac_pe_parse(fixture.data, fixture.size, &image) == AC_PE_OK);
    AC_CHECK(ac_pe_parse_runtime_metadata(&image, &metadata) == AC_PE_OK);
    {
        const AcPeControlTable *tls = ac_test_find_table(&metadata, AC_PE_TABLE_TLS_CALLBACKS);

        AC_CHECK(tls != NULL && tls->invalid_entries == 1u);
    }
    ac_test_put64(
        fixture.data,
        AC_FX_X64_TLS_CALLBACKS_RAW,
        AC_FX_X64_IMAGE_BASE + AC_FX_X64_TLS_CALLBACK_RVA);

    /* AddressOfCallBacks outside the image drops only the TLS directory. */
    ac_test_put64(fixture.data, AC_FX_X64_TLS_DIRECTORY_RAW + 24u, 0x10u);
    AC_CHECK(ac_pe_parse(fixture.data, fixture.size, &image) == AC_PE_OK);
    AC_CHECK(ac_pe_parse_runtime_metadata(&image, &metadata) == AC_PE_OK);
    AC_CHECK(metadata.tls_status == AC_PE_ERR_MALFORMED);
    AC_CHECK(metadata.load_config_status == AC_PE_OK);
    AC_CHECK(ac_test_find_table(&metadata, AC_PE_TABLE_TLS_CALLBACKS) == NULL);
    AC_CHECK(ac_test_find_slot(&metadata, AC_PE_SLOT_TLS_INDEX) == NULL);
    ac_test_put64(
        fixture.data,
        AC_FX_X64_TLS_DIRECTORY_RAW + 24u,
        AC_FX_X64_IMAGE_BASE + AC_FX_X64_TLS_CALLBACKS_RVA);

    /* A runtime function whose begin address lies in data is invalid. */
    ac_test_put32(fixture.data, AC_FX_X64_PDATA_RAW, AC_FX_X64_CFG_TABLE_RVA);
    AC_CHECK(ac_pe_parse(fixture.data, fixture.size, &image) == AC_PE_OK);
    AC_CHECK(ac_pe_parse_runtime_metadata(&image, &metadata) == AC_PE_OK);
    {
        const AcPeControlTable *pdata = ac_test_find_table(&metadata, AC_PE_TABLE_EXCEPTION);

        AC_CHECK(pdata != NULL && pdata->invalid_entries == 1u);
    }
    ac_test_put32(fixture.data, AC_FX_X64_PDATA_RAW, AC_FX_X64_TEXT_RVA + 0x10u);

    /* Every byte of the load config and TLS data replaced by boundary values,
       and every truncation of the file, keeps all results inside the image. */
    ac_test_metadata_sweep(
        fixture.data,
        fixture.size,
        AC_FX_X64_LOAD_CONFIG_RAW,
        AC_FX_X64_LOAD_CONFIG_RAW + 320u);
    ac_test_metadata_sweep(
        fixture.data,
        fixture.size,
        AC_FX_X64_TLS_DIRECTORY_RAW,
        AC_FX_X64_TLS_CALLBACKS_RAW + 16u);
    for (length = 0; length <= fixture.size; length += 7u) {
        if (ac_pe_parse(fixture.data, length, &image) == AC_PE_OK) {
            AC_CHECK(ac_pe_parse_runtime_metadata(&image, &metadata) == AC_PE_OK);
            ac_test_check_metadata_bounds(&image, &metadata);
        }
    }

    free(fixture.data);
}

static void test_pe_loader_slot_mask(void)
{
    AcTestFixture fixture;
    AcPeImage image;
    AcPeRuntimeMetadata metadata;
    AcPeMask mask;

    AC_CHECK(ac_test_load_fixture(AC_FX_X64_FILE, &fixture));
    if (fixture.data == NULL) {
        return;
    }
    AC_CHECK(ac_pe_parse(fixture.data, fixture.size, &image) == AC_PE_OK);
    AC_CHECK(ac_pe_parse_runtime_metadata(&image, &metadata) == AC_PE_OK);

    ac_pe_mask_init(&mask);
    AC_CHECK(ac_pe_mask_loader_slots(&metadata, &mask) == AC_PE_OK);
    ac_pe_mask_finalize(&mask);
    AC_CHECK(ac_pe_mask_covers(&mask, AC_FX_X64_GUARD_CHECK_SLOT_RVA));
    AC_CHECK(ac_pe_mask_covers(&mask, AC_FX_X64_GUARD_DISPATCH_SLOT_RVA + 7u));
    AC_CHECK(!ac_pe_mask_covers(&mask, AC_FX_X64_GUARD_DISPATCH_SLOT_RVA + 8u));
    AC_CHECK(ac_pe_mask_covers(&mask, AC_FX_X64_SECURITY_COOKIE_RVA + 7u));
    AC_CHECK(ac_pe_mask_covers(&mask, AC_FX_X64_TLS_INDEX_RVA + 3u));
    AC_CHECK(!ac_pe_mask_covers(&mask, AC_FX_X64_TLS_INDEX_RVA + 4u));
    AC_CHECK(!ac_pe_mask_covers(&mask, AC_FX_X64_CFG_TABLE_RVA));
    AC_CHECK(ac_pe_mask_loader_slots(NULL, &mask) == AC_PE_ERR_MALFORMED);
    AC_CHECK(ac_pe_mask_loader_slots(&metadata, NULL) == AC_PE_ERR_MALFORMED);
    ac_pe_mask_free(&mask);

    free(fixture.data);
}

static void test_pe_materialize_range(void)
{
    AcTestFixture fixture;
    AcPeImage image;
    AcPeMask mask;
    const AcPeSection *text;
    uint8_t *by_section;
    uint8_t *by_range;
    uint8_t window[0x40];
    const int64_t delta = -0x30000000ll;

    AC_CHECK(ac_test_load_fixture(AC_FX_X64_FILE, &fixture));
    if (fixture.data == NULL) {
        return;
    }
    AC_CHECK(ac_pe_parse(fixture.data, fixture.size, &image) == AC_PE_OK);
    text = ac_pe_find_section_by_rva(&image, AC_FX_X64_TEXT_RVA);
    AC_CHECK(text != NULL);
    by_section = (uint8_t *)malloc(AC_FX_X64_TEXT_SIZE);
    by_range = (uint8_t *)malloc(AC_FX_X64_TEXT_SIZE);
    AC_CHECK(by_section != NULL && by_range != NULL);
    if (text == NULL || by_section == NULL || by_range == NULL) {
        free(by_section);
        free(by_range);
        free(fixture.data);
        return;
    }

    /* A whole section through either path yields identical bytes. */
    ac_pe_mask_init(&mask);
    AC_CHECK(ac_pe_materialize_section(&image, text, by_section, AC_FX_X64_TEXT_SIZE) == AC_PE_OK);
    AC_CHECK(ac_pe_apply_relocations(&image, text, by_section, delta, &mask) == AC_PE_OK);
    AC_CHECK(ac_pe_materialize_range(
                 &image, AC_FX_X64_TEXT_RVA, AC_FX_X64_TEXT_SIZE, delta, by_range, &mask) ==
             AC_PE_OK);
    AC_CHECK(memcmp(by_section, by_range, AC_FX_X64_TEXT_SIZE) == 0);
    AC_CHECK(ac_test_get64(by_range, AC_FX_X64_TEXT_RELOC_RVA - AC_FX_X64_TEXT_RVA) ==
             (uint64_t)((int64_t)(AC_FX_X64_IMAGE_BASE + 0x3040u) + delta));

    /* A sub-range starting mid-relocation is still rebased consistently. */
    AC_CHECK(ac_pe_materialize_range(
                 &image, AC_FX_X64_TEXT_RELOC_RVA, 8u, delta, window, &mask) == AC_PE_OK);
    AC_CHECK(memcmp(window, by_range + (AC_FX_X64_TEXT_RELOC_RVA - AC_FX_X64_TEXT_RVA), 8u) == 0);

    /* TLS callback array: relocated pointer, then the terminator. */
    AC_CHECK(ac_pe_materialize_range(
                 &image, AC_FX_X64_TLS_CALLBACKS_RVA, 16u, delta, window, &mask) == AC_PE_OK);
    AC_CHECK(ac_test_get64(window, 0) ==
             (uint64_t)((int64_t)(AC_FX_X64_IMAGE_BASE + AC_FX_X64_TLS_CALLBACK_RVA) + delta));
    AC_CHECK(ac_test_get64(window, 8u) == 0);

    /* Headers come from the start of the file. */
    AC_CHECK(ac_pe_materialize_range(&image, 0, 0x40u, 0, window, &mask) == AC_PE_OK);
    AC_CHECK(memcmp(window, fixture.data, 0x40u) == 0);

    /* The gap between .rdata's end and .data is not file backed: zero and
       masked. The range crosses from backed into unbacked bytes. */
    ac_pe_mask_clear(&mask);
    AC_CHECK(ac_pe_materialize_range(
                 &image, AC_FX_X64_RDATA_RVA + 0x3f0u, 0x20u, 0, window, &mask) == AC_PE_OK);
    ac_pe_mask_finalize(&mask);
    AC_CHECK(!ac_pe_mask_covers(&mask, AC_FX_X64_RDATA_RVA + 0x3f0u));
    AC_CHECK(ac_pe_mask_covers(&mask, AC_FX_X64_RDATA_RVA + 0x400u));
    AC_CHECK(ac_pe_mask_covers(&mask, AC_FX_X64_RDATA_RVA + 0x40fu));
    AC_CHECK(window[0x10] == 0 && window[0x1f] == 0);

    /* Invalid requests. */
    AC_CHECK(ac_pe_materialize_range(&image, 0, 0, 0, window, &mask) == AC_PE_ERR_MALFORMED);
    AC_CHECK(ac_pe_materialize_range(
                 &image, AC_FX_X64_SIZE_OF_IMAGE - 8u, 16u, 0, window, &mask) ==
             AC_PE_ERR_MALFORMED);
    AC_CHECK(ac_pe_materialize_range(
                 &image, 0xfffffff8u, 16u, 0, window, &mask) == AC_PE_ERR_MALFORMED);
    AC_CHECK(ac_pe_materialize_range(&image, 0, 8u, 0, window, NULL) == AC_PE_ERR_MALFORMED);
    AC_CHECK(ac_pe_materialize_range(NULL, 0, 8u, 0, window, &mask) == AC_PE_ERR_MALFORMED);

    ac_pe_mask_free(&mask);
    free(by_section);
    free(by_range);
    free(fixture.data);
}

static void test_pe_find_difference(void)
{
    const uint8_t left[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    uint8_t right[8];
    uint32_t first = 99;
    uint32_t last = 99;

    memcpy(right, left, sizeof(right));
    AC_CHECK(!ac_pe_find_difference(left, right, sizeof(left), &first, &last));
    AC_CHECK(first == 99 && last == 99);

    right[3] = 0;
    AC_CHECK(ac_pe_find_difference(left, right, sizeof(left), &first, &last));
    AC_CHECK(first == 3 && last == 3);

    right[0] = 0;
    right[7] = 0;
    AC_CHECK(ac_pe_find_difference(left, right, sizeof(left), &first, &last));
    AC_CHECK(first == 0 && last == 7);

    AC_CHECK(ac_pe_find_difference(left, right, sizeof(left), NULL, NULL));
    AC_CHECK(!ac_pe_find_difference(left, right, 0, &first, &last));
    AC_CHECK(!ac_pe_find_difference(NULL, right, 8u, &first, &last));
}

/* Applies the canonical hot patch at `entry` (offset in `code`). */
static void ac_test_apply_hotpatch(uint8_t *code, uint32_t entry, int32_t displacement)
{
    code[entry - 5u] = 0xe9u;
    ac_test_put32(code, entry - 4u, (uint32_t)displacement);
    code[entry] = 0xebu;
    code[entry + 1u] = 0xf9u;
}

static void test_pe_hotpatch_contract(void)
{
    AcTestFixture fixture;
    AcPeImage image;
    AcPeMask mask;
    uint8_t expected[0x200];
    uint8_t observed[0x200];
    AcPeHotpatch patch;
    const uint32_t cc_entry = AC_FX_X86_HOTPATCH_CC_ENTRY_RVA - AC_FX_X86_TEXT_RVA;
    const uint32_t nop_entry = AC_FX_X86_HOTPATCH_NOP_ENTRY_RVA - AC_FX_X86_TEXT_RVA;
    uint32_t start;

    AC_CHECK(ac_test_load_fixture(AC_FX_X86_FILE, &fixture));
    if (fixture.data == NULL) {
        return;
    }
    AC_CHECK(ac_pe_parse(fixture.data, fixture.size, &image) == AC_PE_OK);
    ac_pe_mask_init(&mask);
    AC_CHECK(ac_pe_materialize_range(
                 &image, AC_FX_X86_TEXT_RVA, sizeof(expected), 0, expected, &mask) == AC_PE_OK);

    /* The x86 /hotpatch entry: mov edi, edi behind 0xCC padding. */
    AC_CHECK(expected[cc_entry] == 0x8bu && expected[cc_entry + 1u] == 0xffu);
    memcpy(observed, expected, sizeof(observed));
    ac_test_apply_hotpatch(observed, cc_entry, 0x100);
    AC_CHECK(ac_pe_match_hotpatch(expected, observed, sizeof(expected), AC_FX_X86_TEXT_RVA, &patch));
    AC_CHECK(patch.entry_rva == AC_FX_X86_HOTPATCH_CC_ENTRY_RVA);
    AC_CHECK(patch.padding_rva == AC_FX_X86_HOTPATCH_CC_ENTRY_RVA - 5u);
    AC_CHECK(patch.padding_byte == 0xccu);
    AC_CHECK(patch.displacement == 0x100);
    AC_CHECK(ac_pe_hotpatch_target(&patch, 0x10000000u, false) ==
             0x10000000u + AC_FX_X86_HOTPATCH_CC_ENTRY_RVA + 0x100u);

    /* Every window that holds the 7 patched bytes classifies identically,
       including windows that start or end exactly on the patch, as a
       straddled 4 KiB block boundary produces. */
    for (start = cc_entry - 12u; start <= cc_entry - 5u; ++start) {
        uint32_t end;

        for (end = cc_entry + 2u; end <= cc_entry + 10u; ++end) {
            AcPeHotpatch window_patch;

            AC_CHECK(ac_pe_match_hotpatch(
                expected + start,
                observed + start,
                end - start,
                AC_FX_X86_TEXT_RVA + start,
                &window_patch));
            AC_CHECK(window_patch.entry_rva == AC_FX_X86_HOTPATCH_CC_ENTRY_RVA);
        }
    }
    /* A window that cuts off part of the patch cannot prove the contract. */
    AC_CHECK(!ac_pe_match_hotpatch(
        expected + cc_entry - 4u,
        observed + cc_entry - 4u,
        12u,
        AC_FX_X86_TEXT_RVA + cc_entry - 4u,
        &patch));
    AC_CHECK(!ac_pe_match_hotpatch(
        expected + cc_entry - 8u,
        observed + cc_entry - 8u,
        9u,
        AC_FX_X86_TEXT_RVA + cc_entry - 8u,
        &patch));

    /* Negative displacement and 0x90 padding. */
    memcpy(observed, expected, sizeof(observed));
    ac_test_apply_hotpatch(observed, nop_entry, -0x1060);
    AC_CHECK(ac_pe_match_hotpatch(expected, observed, sizeof(expected), AC_FX_X86_TEXT_RVA, &patch));
    AC_CHECK(patch.entry_rva == AC_FX_X86_HOTPATCH_NOP_ENTRY_RVA);
    AC_CHECK(patch.padding_byte == 0x90u);
    AC_CHECK(ac_pe_hotpatch_target(&patch, 0x10000000u, false) == 0x10000000u);
    /* Wraps modulo 2^32 for 32-bit images only. */
    AC_CHECK(ac_pe_hotpatch_target(&patch, 0, false) == 0);
    patch.displacement = -0x2000;
    AC_CHECK(ac_pe_hotpatch_target(&patch, 0, false) == 0xfffff060u);
    AC_CHECK(ac_pe_hotpatch_target(&patch, 0, true) == 0xfffffffffffff060ull);
    AC_CHECK(ac_pe_hotpatch_target(NULL, 0, true) == 0);

    /* Staged patch: padding written, entry not yet switched. */
    memcpy(observed, expected, sizeof(observed));
    ac_test_apply_hotpatch(observed, cc_entry, 0x100);
    observed[cc_entry] = expected[cc_entry];
    observed[cc_entry + 1u] = expected[cc_entry + 1u];
    AC_CHECK(!ac_pe_match_hotpatch(expected, observed, sizeof(expected), AC_FX_X86_TEXT_RVA, &patch));

    /* Entry switched to a short jump with no padding jump behind it. */
    memcpy(observed, expected, sizeof(observed));
    observed[cc_entry] = 0xebu;
    observed[cc_entry + 1u] = 0xf9u;
    AC_CHECK(!ac_pe_match_hotpatch(expected, observed, sizeof(expected), AC_FX_X86_TEXT_RVA, &patch));

    /* Detours-style 5-byte jump at the entry. */
    memcpy(observed, expected, sizeof(observed));
    observed[cc_entry] = 0xe9u;
    ac_test_put32(observed, cc_entry + 1u, 0x12345678u);
    AC_CHECK(!ac_pe_match_hotpatch(expected, observed, sizeof(expected), AC_FX_X86_TEXT_RVA, &patch));

    /* A hot patch plus one more modified byte is not a hot patch. */
    memcpy(observed, expected, sizeof(observed));
    ac_test_apply_hotpatch(observed, cc_entry, 0x100);
    observed[cc_entry + 2u] ^= 0xffu;
    AC_CHECK(!ac_pe_match_hotpatch(expected, observed, sizeof(expected), AC_FX_X86_TEXT_RVA, &patch));
    memcpy(observed, expected, sizeof(observed));
    ac_test_apply_hotpatch(observed, cc_entry, 0x100);
    observed[0x1f0] ^= 0xffu;
    AC_CHECK(!ac_pe_match_hotpatch(expected, observed, sizeof(expected), AC_FX_X86_TEXT_RVA, &patch));

    /* The same bytes over real code instead of padding. */
    memcpy(observed, expected, sizeof(observed));
    ac_test_apply_hotpatch(observed, 0x25u, 0x100);
    AC_CHECK(!ac_pe_match_hotpatch(expected, observed, sizeof(expected), AC_FX_X86_TEXT_RVA, &patch));

    /* Mixed padding bytes are not linker padding. */
    memcpy(observed, expected, sizeof(observed));
    expected[cc_entry - 3u] = 0x90u;
    ac_test_apply_hotpatch(observed, cc_entry, 0x100);
    AC_CHECK(!ac_pe_match_hotpatch(expected, observed, sizeof(expected), AC_FX_X86_TEXT_RVA, &patch));
    expected[cc_entry - 3u] = 0xccu;

    /* Uniform bytes that are not padding (zeros, e.g. data merged into code). */
    memset(expected + cc_entry - 5u, 0x00, 5u);
    AC_CHECK(!ac_pe_match_hotpatch(expected, observed, sizeof(expected), AC_FX_X86_TEXT_RVA, &patch));
    memset(expected + cc_entry - 5u, 0xcc, 5u);
    AC_CHECK(ac_pe_match_hotpatch(expected, observed, sizeof(expected), AC_FX_X86_TEXT_RVA, &patch));

    /* No difference, short windows and NULL arguments. */
    AC_CHECK(!ac_pe_match_hotpatch(expected, expected, sizeof(expected), AC_FX_X86_TEXT_RVA, &patch));
    AC_CHECK(!ac_pe_match_hotpatch(expected, observed, 6u, AC_FX_X86_TEXT_RVA, &patch));
    AC_CHECK(!ac_pe_match_hotpatch(NULL, observed, sizeof(expected), 0, &patch));
    AC_CHECK(!ac_pe_match_hotpatch(expected, observed, sizeof(expected), 0, NULL));
    /* An entry RVA past 4 GiB cannot exist. */
    memcpy(observed, expected, sizeof(observed));
    ac_test_apply_hotpatch(observed, cc_entry, 0x100);
    AC_CHECK(!ac_pe_match_hotpatch(
        expected + cc_entry - 5u,
        observed + cc_entry - 5u,
        7u,
        0xfffffffcu,
        &patch));

    ac_pe_mask_free(&mask);
    free(fixture.data);

    /* x64 functions have 6 bytes of padding; the last 5 carry the jump. */
    AC_CHECK(ac_test_load_fixture(AC_FX_X64_FILE, &fixture));
    if (fixture.data == NULL) {
        return;
    }
    AC_CHECK(ac_pe_parse(fixture.data, fixture.size, &image) == AC_PE_OK);
    ac_pe_mask_init(&mask);
    AC_CHECK(ac_pe_materialize_range(
                 &image, AC_FX_X64_TEXT_RVA, sizeof(expected), 0, expected, &mask) == AC_PE_OK);
    memcpy(observed, expected, sizeof(observed));
    ac_test_apply_hotpatch(observed, AC_FX_X64_HOTPATCH_ENTRY_RVA - AC_FX_X64_TEXT_RVA, -0x40);
    AC_CHECK(ac_pe_match_hotpatch(expected, observed, sizeof(expected), AC_FX_X64_TEXT_RVA, &patch));
    AC_CHECK(patch.entry_rva == AC_FX_X64_HOTPATCH_ENTRY_RVA);
    AC_CHECK(ac_pe_hotpatch_target(&patch, AC_FX_X64_IMAGE_BASE, true) ==
             AC_FX_X64_IMAGE_BASE + AC_FX_X64_HOTPATCH_ENTRY_RVA - 0x40u);
    ac_pe_mask_free(&mask);
    free(fixture.data);
}

/* ---- Loader simulation ---------------------------------------------------
 * An independent, deliberately simple model of what the Windows loader does
 * to an image: map headers and sections, apply base relocations, bind the
 * IAT, and write the security cookie, TLS index and guard function pointers.
 * The collector's pure pipeline must find no difference in any executable
 * section or control table of the result, and must locate a single modified
 * byte exactly. */

typedef struct AcTestMapped {
    uint8_t *bytes;
    uint32_t size;
    uint64_t base;
} AcTestMapped;

static uint32_t ac_test_get32(const uint8_t *buffer, size_t offset)
{
    return (uint32_t)buffer[offset] |
           ((uint32_t)buffer[offset + 1u] << 8) |
           ((uint32_t)buffer[offset + 2u] << 16) |
           ((uint32_t)buffer[offset + 3u] << 24);
}

static bool ac_test_simulate_loader(
    const AcPeImage *image,
    const AcPeRuntimeMetadata *metadata,
    uint64_t base,
    AcTestMapped *mapped)
{
    const int64_t delta = (int64_t)(base - image->image_base);
    const uint32_t pointer = image->is_64bit ? 8u : 4u;
    const AcPeDirectory *reloc = &image->directories[AC_PE_DIRECTORY_BASERELOC];
    const AcPeDirectory *iat = &image->directories[AC_PE_DIRECTORY_IAT];
    uint16_t index;
    uint32_t slot;

    mapped->bytes = NULL;
    /* The simulator trusts its fixtures' layout; bound it anyway. */
    if (image->size_of_image == 0 || image->size_of_image > AC_TEST_MAX_FIXTURE_BYTES ||
        image->size_of_headers > image->size_of_image ||
        image->size_of_headers > image->size) {
        return false;
    }
    mapped->size = image->size_of_image;
    mapped->base = base;
    /* A fixed-size buffer: the allocation never depends on file contents. */
    mapped->bytes = (uint8_t *)calloc(1u, AC_TEST_MAX_FIXTURE_BYTES);
    if (mapped->bytes == NULL) {
        return false;
    }
#define AC_TEST_FITS(offset, width) ((uint64_t)(offset) + (width) <= (uint64_t)mapped->size)

    memcpy(mapped->bytes, image->data, image->size_of_headers);
    for (index = 0; index < image->section_count; ++index) {
        const AcPeSection *section = &image->sections[index];
        const uint32_t copy = section->raw_size < section->virtual_size
            ? section->raw_size
            : section->virtual_size;

        if (!AC_TEST_FITS(section->virtual_address, copy) ||
            (uint64_t)section->raw_offset + copy > image->size) {
            goto fail;
        }
        memcpy(mapped->bytes + section->virtual_address, image->data + section->raw_offset, copy);
    }

    if (reloc->rva != 0) {
        uint64_t cursor = reloc->rva;
        const uint64_t limit = (uint64_t)reloc->rva + reloc->size;

        if (limit > mapped->size) {
            goto fail;
        }
        while (cursor + 8u <= limit) {
            const uint32_t page = ac_test_get32(mapped->bytes, (size_t)cursor);
            const uint32_t block = ac_test_get32(mapped->bytes, (size_t)cursor + 4u);
            uint64_t entry;

            if (block < 8u || cursor + block > limit) {
                goto fail;
            }
            for (entry = cursor + 8u; entry + 2u <= cursor + block; entry += 2u) {
                const uint16_t value = (uint16_t)(
                    mapped->bytes[entry] | (mapped->bytes[entry + 1u] << 8));
                const uint32_t target = page + (value & 0x0fffu);

                if ((value >> 12) == 10u) {
                    if (!AC_TEST_FITS(target, 8u)) {
                        goto fail;
                    }
                    ac_test_put64(mapped->bytes, target,
                                  ac_test_get64(mapped->bytes, target) + (uint64_t)delta);
                } else if ((value >> 12) == 3u) {
                    if (!AC_TEST_FITS(target, 4u)) {
                        goto fail;
                    }
                    ac_test_put32(mapped->bytes, target,
                                  ac_test_get32(mapped->bytes, target) + (uint32_t)delta);
                }
            }
            cursor += block;
        }
    }

    /* Bind imports to addresses in some other module. */
    for (slot = 0; iat->rva != 0 && slot + pointer <= iat->size; slot += pointer) {
        if (!AC_TEST_FITS((uint64_t)iat->rva + slot, pointer)) {
            goto fail;
        }
        if (image->is_64bit) {
            ac_test_put64(mapped->bytes, iat->rva + slot, 0x7ffb00001000ull + slot);
        } else {
            ac_test_put32(mapped->bytes, iat->rva + slot, 0x77001000u + slot);
        }
    }

    for (slot = 0; slot < metadata->slot_count && slot < AC_PE_MAX_LOADER_SLOTS; ++slot) {
        const AcPeLoaderSlot *loader_slot = &metadata->slots[slot];
        const uint64_t value = loader_slot->function_pointer
            ? 0x7ffb00002000ull + slot
            : 0x5a5a5a5a5a5a5a5aull;

        if (!AC_TEST_FITS(loader_slot->rva, loader_slot->width)) {
            goto fail;
        }
        if (loader_slot->width == 8u) {
            ac_test_put64(mapped->bytes, loader_slot->rva, value);
        } else {
            ac_test_put32(mapped->bytes, loader_slot->rva, (uint32_t)value);
        }
    }
#undef AC_TEST_FITS
    return true;

fail:
    free(mapped->bytes);
    mapped->bytes = NULL;
    return false;
}

/* Runs the collector's comparison over every executable section and control
   table. Returns the number of differing ranges; the first differing RVA is
   stored in `first_rva_out`. */
static uint32_t ac_test_compare_mapped(
    const AcPeImage *image,
    const AcPeRuntimeMetadata *metadata,
    const AcTestMapped *mapped,
    uint32_t *first_rva_out)
{
    const int64_t delta = (int64_t)(mapped->base - image->image_base);
    AcPeMask mask;
    uint32_t ranges[AC_PE_MAX_SECTIONS + AC_PE_MAX_CONTROL_TABLES][2];
    uint32_t range_count = 0;
    uint32_t differences = 0;
    uint32_t index;

    ac_pe_mask_init(&mask);
    AC_CHECK(ac_pe_mask_import_tables(image, &mask) == AC_PE_OK);
    AC_CHECK(ac_pe_mask_loader_slots(metadata, &mask) == AC_PE_OK);

    for (index = 0; index < image->section_count; ++index) {
        if (ac_pe_section_is_executable(&image->sections[index])) {
            ranges[range_count][0] = image->sections[index].virtual_address;
            ranges[range_count][1] = image->sections[index].virtual_size;
            ++range_count;
        }
    }
    for (index = 0; index < metadata->table_count; ++index) {
        ranges[range_count][0] = metadata->tables[index].rva;
        ranges[range_count][1] = metadata->tables[index].size;
        ++range_count;
    }

    for (index = 0; index < range_count; ++index) {
        const uint32_t rva = ranges[index][0];
        const uint32_t size = ranges[index][1];
        uint8_t *expected = (uint8_t *)malloc(size);
        uint8_t *observed = (uint8_t *)malloc(size);
        uint32_t first = 0;

        AC_CHECK(expected != NULL && observed != NULL);
        if (expected != NULL && observed != NULL) {
            AC_CHECK(ac_pe_materialize_range(image, rva, size, delta, expected, &mask) == AC_PE_OK);
            ac_pe_mask_finalize(&mask);
            memcpy(observed, mapped->bytes + rva, size);
            ac_pe_mask_zero(&mask, expected, rva, size);
            ac_pe_mask_zero(&mask, observed, rva, size);
            if (ac_pe_find_difference(expected, observed, size, &first, NULL)) {
                if (differences == 0) {
                    *first_rva_out = rva + first;
                }
                ++differences;
            }
        }
        free(expected);
        free(observed);
    }
    ac_pe_mask_free(&mask);
    return differences;
}

static void ac_test_simulate_fixture(const char *name, uint64_t base, uint32_t code_rva, uint32_t table_rva)
{
    AcTestFixture fixture;
    AcPeImage image;
    AcPeRuntimeMetadata metadata;
    AcTestMapped mapped;
    uint32_t first = 0;

    AC_CHECK(ac_test_load_fixture(name, &fixture));
    if (fixture.data == NULL) {
        return;
    }
    AC_CHECK(ac_pe_parse(fixture.data, fixture.size, &image) == AC_PE_OK);
    AC_CHECK(ac_pe_parse_runtime_metadata(&image, &metadata) == AC_PE_OK);
    AC_CHECK(ac_test_simulate_loader(&image, &metadata, base, &mapped));
    if (mapped.bytes == NULL) {
        free(fixture.data);
        return;
    }

    /* Supported loader fixups produce no difference. */
    AC_CHECK(ac_test_compare_mapped(&image, &metadata, &mapped, &first) == 0);

    /* The loader really wrote every slot: without the slot mask each one
       would be a difference. */
    {
        uint32_t slot;

        for (slot = 0; slot < metadata.slot_count; ++slot) {
            const AcPeLoaderSlot *loader_slot = &metadata.slots[slot];
            uint8_t on_disk[8];
            AcPeMask scratch;

            ac_pe_mask_init(&scratch);
            AC_CHECK(ac_pe_materialize_range(
                         &image,
                         loader_slot->rva,
                         loader_slot->width,
                         (int64_t)(base - image.image_base),
                         on_disk,
                         &scratch) == AC_PE_OK);
            AC_CHECK(memcmp(on_disk, mapped.bytes + loader_slot->rva, loader_slot->width) != 0);
            ac_pe_mask_free(&scratch);
        }
    }

    /* A one-byte instruction patch is located exactly. */
    mapped.bytes[code_rva] ^= 0x01u;
    AC_CHECK(ac_test_compare_mapped(&image, &metadata, &mapped, &first) == 1u);
    AC_CHECK(first == code_rva);
    mapped.bytes[code_rva] ^= 0x01u;

    /* So is a modified control-table entry. */
    if (table_rva != 0) {
        mapped.bytes[table_rva + 1u] ^= 0x10u;
        AC_CHECK(ac_test_compare_mapped(&image, &metadata, &mapped, &first) == 1u);
        AC_CHECK(first == table_rva + 1u);
        mapped.bytes[table_rva + 1u] ^= 0x10u;
    }
    AC_CHECK(ac_test_compare_mapped(&image, &metadata, &mapped, &first) == 0);

    free(mapped.bytes);
    free(fixture.data);
}

static void test_pe_loader_simulation(void)
{
    /* Rebased up, rebased down and loaded at the preferred base. */
    ac_test_simulate_fixture(
        AC_FX_X64_FILE, 0x7ff712340000ull,
        AC_FX_X64_HOTPATCH_ENTRY_RVA + 3u, AC_FX_X64_CFG_TABLE_RVA);
    ac_test_simulate_fixture(
        AC_FX_X64_FILE, AC_FX_X64_IMAGE_BASE,
        AC_FX_X64_TEXT_RELOC_RVA + 2u, AC_FX_X64_TLS_CALLBACKS_RVA);
    ac_test_simulate_fixture(
        AC_FX_X86_FILE, 0x00010000u,
        AC_FX_X86_HOTPATCH_CC_ENTRY_RVA, AC_FX_X86_SAFESEH_RVA);
    ac_test_simulate_fixture(
        AC_FX_X86_FILE, 0x6f000000u,
        AC_FX_X86_TEXT_RELOC_RVA, AC_FX_X86_CFG_TABLE_RVA);
    ac_test_simulate_fixture(
        AC_FX_MINGW_FILE, 0x10000000ull,
        0x1010u, AC_FX_MINGW_TLS_CALLBACKS_RVA);
}

static void test_schedule_delay_bounds(void)
{
    AC_CHECK(ac_schedule_delay_from_random(4000u, 6000u, 0u) == 4000u);
    AC_CHECK(ac_schedule_delay_from_random(4000u, 6000u, 2000u) == 6000u);
    AC_CHECK(ac_schedule_delay_from_random(4000u, 6000u, 2001u) == 4000u);
    AC_CHECK(ac_schedule_delay_from_random(5000u, 4000u, 42u) == 5000u);
}

static void test_schedule_permutation(void)
{
    bool observed[65];
    size_t position;
    const size_t step = ac_schedule_coprime_step(65u, 10u);

    memset(observed, 0, sizeof(observed));
    AC_CHECK(step > 0u && step < 65u);
    for (position = 0; position < 65u; ++position) {
        const size_t index = ac_schedule_permutation_index(
            position, 65u, 37u, step);
        AC_CHECK(index < 65u);
        if (index >= 65u) {
            return;
        }
        AC_CHECK(!observed[index]);
        observed[index] = true;
    }
    for (position = 0; position < 65u; ++position) {
        AC_CHECK(observed[position]);
    }
}

static void test_schedule_singleton(void)
{
    AC_CHECK(ac_schedule_coprime_step(0u, 99u) == 1u);
    AC_CHECK(ac_schedule_coprime_step(1u, 99u) == 1u);
    AC_CHECK(ac_schedule_permutation_index(100u, 1u, 88u, 1u) == 0u);
    AC_CHECK(ac_schedule_permutation_index(100u, 0u, 88u, 1u) == 0u);
}

static void test_schedule_large_counts(void)
{
    const size_t count = SIZE_MAX;
    const size_t step = ac_schedule_coprime_step(count, (uint64_t)(SIZE_MAX - 1u));

    AC_CHECK(step == SIZE_MAX - 1u);
    /* 2 * (n - 1) mod n == n - 2; a wrapping product yields n - 3. */
    AC_CHECK(ac_schedule_permutation_index(2u, count, 0u, step) == count - 2u);
    AC_CHECK(ac_schedule_permutation_index(1u, count, count - 1u, step) == count - 2u);
    AC_CHECK(ac_schedule_permutation_index(0u, count, count - 1u, step) == count - 1u);
    /* (n - 1) + (n - 1) mod n == n - 2; a wrapping sum yields n - 3. */
    AC_CHECK(ac_schedule_cyclic_index(count - 1u, count, count - 1u) == count - 2u);
    AC_CHECK(ac_schedule_cyclic_index(count, count, 5u) == 5u);
}

static void test_schedule_fair_windows(void)
{
    bool visited[129];
    size_t cursor = 73u;
    size_t epoch;

    memset(visited, 0, sizeof(visited));
    for (epoch = 0; epoch < 3u; ++epoch) {
        size_t position;
        for (position = 0; position < 64u; ++position) {
            visited[ac_schedule_cyclic_index(position, 129u, cursor)] = true;
        }
        cursor = ac_schedule_cyclic_index(64u, 129u, cursor);
    }
    for (epoch = 0; epoch < 129u; ++epoch) {
        AC_CHECK(visited[epoch]);
    }
    AC_CHECK(visited[128]); /* A high-address payload after 128 decoys is visited. */
}

static uint8_t ac_test_nibble(char value)
{
    if (value >= '0' && value <= '9') {
        return (uint8_t)(value - '0');
    }
    AC_CHECK(value >= 'a' && value <= 'f');
    return (uint8_t)(value - 'a' + 10);
}

static void ac_test_hex(const char *text, uint8_t *bytes, size_t count)
{
    size_t index;

    for (index = 0; index < count; ++index) {
        bytes[index] = (uint8_t)((ac_test_nibble(text[index * 2u]) << 4u) |
                                 ac_test_nibble(text[index * 2u + 1u]));
    }
}

static bool ac_test_sha512_matches(const void *data, size_t length, const char *expected)
{
    uint8_t digest[AC_SHA512_DIGEST_SIZE];
    uint8_t wanted[AC_SHA512_DIGEST_SIZE];

    ac_sha512(data, length, digest);
    ac_test_hex(expected, wanted, sizeof(wanted));
    return memcmp(digest, wanted, sizeof(digest)) == 0;
}

static void test_sha512_vectors(void)
{
    static const char two_block[] =
        "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
        "ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
    AcSha512 context;
    uint8_t digest[AC_SHA512_DIGEST_SIZE];
    uint8_t wanted[AC_SHA512_DIGEST_SIZE];
    uint8_t chunk[1000];
    unsigned int iteration;

    AC_CHECK(ac_test_sha512_matches(
        "",
        0u,
        "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
        "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"));
    AC_CHECK(ac_test_sha512_matches(
        two_block,
        sizeof(two_block) - 1u,
        "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018"
        "501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"));

    memset(chunk, 'a', sizeof(chunk));
    ac_sha512_init(&context);
    for (iteration = 0; iteration < 1000u; ++iteration) {
        ac_sha512_update(&context, chunk, sizeof(chunk));
    }
    ac_sha512_final(&context, digest);
    ac_test_hex(
        "e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973eb"
        "de0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b",
        wanted,
        sizeof(wanted));
    AC_CHECK(memcmp(digest, wanted, sizeof(digest)) == 0);
}

static void test_ed25519_rfc8032(void)
{
    static const struct {
        const char *public_key;
        const char *message;
        const char *signature;
    } vectors[] = {
        {
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        },
        {
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
        },
        {
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            "af82",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
            "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
        }
    };
    size_t index;

    for (index = 0; index < sizeof(vectors) / sizeof(vectors[0]); ++index) {
        uint8_t public_key[AC_ED25519_PUBLIC_KEY_SIZE];
        uint8_t signature[AC_ED25519_SIGNATURE_SIZE];
        uint8_t message[2];
        const size_t message_length = strlen(vectors[index].message) / 2u;

        ac_test_hex(vectors[index].public_key, public_key, sizeof(public_key));
        ac_test_hex(vectors[index].signature, signature, sizeof(signature));
        ac_test_hex(vectors[index].message, message, message_length);
        AC_CHECK(ac_ed25519_verify(signature, message, message_length, public_key));

        signature[0] = (uint8_t)(signature[0] ^ 0x01u);
        AC_CHECK(!ac_ed25519_verify(signature, message, message_length, public_key));
        signature[0] = (uint8_t)(signature[0] ^ 0x01u);
        signature[40] = (uint8_t)(signature[40] ^ 0x80u);
        AC_CHECK(!ac_ed25519_verify(signature, message, message_length, public_key));
        signature[40] = (uint8_t)(signature[40] ^ 0x80u);
        if (message_length != 0) {
            message[0] = (uint8_t)(message[0] ^ 0x01u);
            AC_CHECK(!ac_ed25519_verify(signature, message, message_length, public_key));
            message[0] = (uint8_t)(message[0] ^ 0x01u);
        }
        public_key[3] = (uint8_t)(public_key[3] ^ 0x10u);
        AC_CHECK(!ac_ed25519_verify(signature, message, message_length, public_key));
    }
}

static void test_ed25519_rejects_malleable_scalar(void)
{
    /* Adding the group order L to S yields an equivalent but non-canonical signature. */
    static const uint8_t order[32] = {
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
        0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
    };
    uint8_t public_key[AC_ED25519_PUBLIC_KEY_SIZE];
    uint8_t signature[AC_ED25519_SIGNATURE_SIZE];
    unsigned int carry = 0;
    size_t index;

    ac_test_hex(
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        public_key,
        sizeof(public_key));
    ac_test_hex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        signature,
        sizeof(signature));
    for (index = 0; index < 32u; ++index) {
        const unsigned int sum = signature[32u + index] + order[index] + carry;
        signature[32u + index] = (uint8_t)sum;
        carry = sum >> 8u;
    }
    AC_CHECK(carry == 0u);
    AC_CHECK(!ac_ed25519_verify(signature, NULL, 0u, public_key));
    AC_CHECK(!ac_ed25519_verify(signature, NULL, 1u, public_key));
}

/* Fixtures signed with tools/manifest_tool.py using seeds 00..1f (A) and 20..3f (B). */
static const char g_manifest_key_a[] =
    "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8";
static const char g_manifest_key_b[] =
    "29acbae141bccaf0b22e1a94d34d0bc7361e526d0bfe12c89794bc9322966dd7";

static const char g_manifest_v2_key_a[] =
    "ac-manifest-v2\n"
    "application game\n"
    "build-id ababababababababababababababababababababababababababababa"
    "bababab\n"
    "sequence 7\n"
    "not-before 1700000000\n"
    "not-after 1900000000\n"
    "module 11111111111111111111111111111111111111111111111111111111111"
    "11111 game.exe\n"
    "module 22222222222222222222222222222222222222222222222222222222222"
    "22222 client.dll\n"
    "driver 33333333333333333333333333333333333333333333333333333333333"
    "33333 AcTelemetry.sys\n"
    "signature ed25519 56475aa75463474c c4be9ee75ab389b6c6469d503f82c1e"
    "7e014b7d9d9329d2f570680d891a7d1b3863fde2f6265d87b4aa2f8740603e0439"
    "39b4785d8dcf3ec39387899bd40f30e\n";

static const char g_manifest_v2_key_b[] =
    "ac-manifest-v2\n"
    "application game\n"
    "build-id ababababababababababababababababababababababababababababa"
    "bababab\n"
    "sequence 8\n"
    "not-before 1700000000\n"
    "not-after 1900000000\n"
    "module 11111111111111111111111111111111111111111111111111111111111"
    "11111 game.exe\n"
    "signature ed25519 24f6ed6acbfe1009 71806e773139b9ea24efbfe1121bf1b"
    "d4a09063ae469de715a06433600a31e6f0770da1379be3fd35046409c7db1c8c01"
    "f94aaefce76a8dcd492449aeba0ba0b\n";

/* Correctly signed, but "sequence 07" is not a canonical decimal. */
static const char g_manifest_v2_noncanonical[] =
    "ac-manifest-v2\n"
    "application game\n"
    "build-id ababababababababababababababababababababababababababababa"
    "bababab\n"
    "sequence 07\n"
    "not-before 1700000000\n"
    "not-after 1900000000\n"
    "module 11111111111111111111111111111111111111111111111111111111111"
    "11111 game.exe\n"
    "signature ed25519 56475aa75463474c bbd99cae38bbfa56fb04e096f5a33f5"
    "770a48dae6a6fc7aab765f003a9aab5dc44a53b4b2d6cb8bb45dc75d8e054cda85"
    "d91e7d7be3ba51f76df1b13cb914708\n";

/* Signed by tools/manifest_tool.py (seed A) with size= and path= attributes;
   tests/test_manifest_tool.py checks the same bytes. */
static const char g_manifest_v2_attributes[] =
    "ac-manifest-v2\n"
    "application game\n"
    "build-id ababababababababababababababababababababababababababababa"
    "bababab\n"
    "sequence 9\n"
    "not-before 1700000000\n"
    "not-after 1900000000\n"
    "module 11111111111111111111111111111111111111111111111111111111111"
    "11111 game.exe size=1048576 path=game.exe\n"
    "module 22222222222222222222222222222222222222222222222222222222222"
    "22222 client.dll size=4096 path=bin/x64/client.dll\n"
    "driver 33333333333333333333333333333333333333333333333333333333333"
    "33333 AcTelemetry.sys\n"
    "module 44444444444444444444444444444444444444444444444444444444444"
    "44444 plugin.dll path=plugins/plugin.dll\n"
    "signature ed25519 56475aa75463474c 02f4f9e70a92e415ae7ba4deb7e7df3"
    "795471f6d3697b0218190d0a01ab489a4a3f9b222c45cf451b08c005ad3aea8bca"
    "5458b6af6915f742a43884d01e2f80c\n";

#define AC_TEST_MANIFEST_SINK_ENTRIES 4u

typedef struct AcTestManifestSink {
    size_t modules;
    size_t drivers;
    size_t reject_after;
    bool saw_driver_name;
    uint8_t first_digest[AC_SHA256_DIGEST_SIZE];
    AcManifestEnvelopeEntry entries[AC_TEST_MANIFEST_SINK_ENTRIES];
} AcTestManifestSink;

static bool ac_test_manifest_entry(void *user, const AcManifestEnvelopeEntry *entry)
{
    AcTestManifestSink *sink = (AcTestManifestSink *)user;
    const size_t seen = sink->modules + sink->drivers;

    if (seen == 0) {
        memcpy(sink->first_digest, entry->sha256, AC_SHA256_DIGEST_SIZE);
    }
    if (sink->reject_after != 0 && seen >= sink->reject_after) {
        return false;
    }
    if (seen < AC_TEST_MANIFEST_SINK_ENTRIES) {
        sink->entries[seen] = *entry;
    }
    if (entry->kind == AC_MANIFEST_ENVELOPE_DRIVER) {
        ++sink->drivers;
        sink->saw_driver_name = strcmp(entry->file_name, "AcTelemetry.sys") == 0;
    } else {
        ++sink->modules;
    }
    return true;
}

static AcManifestEnvelopeStatus ac_test_verify_manifest(
    const char *text,
    size_t length,
    const char *const *keys,
    size_t key_count,
    uint64_t now,
    uint64_t minimum_sequence,
    AcManifestEnvelope *envelope,
    AcTestManifestSink *sink)
{
    uint8_t public_keys[2][AC_ED25519_PUBLIC_KEY_SIZE];
    AcManifestEnvelopeTrust trust;
    size_t index;

    for (index = 0; index < key_count && index < 2u; ++index) {
        ac_test_hex(keys[index], public_keys[index], AC_ED25519_PUBLIC_KEY_SIZE);
    }
    trust.public_keys = (const uint8_t (*)[AC_ED25519_PUBLIC_KEY_SIZE])public_keys;
    trust.key_count = key_count;
    trust.now_unix = now;
    trust.minimum_sequence = minimum_sequence;
    return ac_manifest_envelope_verify(
        (const uint8_t *)text,
        length,
        &trust,
        envelope,
        ac_test_manifest_entry,
        sink);
}

static void test_manifest_envelope_valid(void)
{
    const char *const keys[] = {g_manifest_key_a};
    AcManifestEnvelope envelope;
    AcTestManifestSink sink;
    char key_id[AC_MANIFEST_ENVELOPE_KEY_ID_HEX_SIZE];
    uint8_t public_key[AC_ED25519_PUBLIC_KEY_SIZE];

    memset(&sink, 0, sizeof(sink));
    AC_CHECK(ac_test_verify_manifest(
                 g_manifest_v2_key_a,
                 sizeof(g_manifest_v2_key_a) - 1u,
                 keys,
                 1u,
                 1800000000u,
                 7u,
                 &envelope,
                 &sink) == AC_MANIFEST_ENVELOPE_OK);
    AC_CHECK(strcmp(envelope.application, "game") == 0);
    AC_CHECK(strcmp(
                 envelope.build_id,
                 "abababababababababababababababababababababababababababababababab") == 0);
    AC_CHECK(envelope.sequence == 7u);
    AC_CHECK(envelope.not_before == 1700000000u);
    AC_CHECK(envelope.not_after == 1900000000u);
    AC_CHECK(envelope.entry_count == 3u);
    AC_CHECK(sink.modules == 2u && sink.drivers == 1u && sink.saw_driver_name);
    AC_CHECK(sink.first_digest[0] == 0x11u && sink.first_digest[31] == 0x11u);

    ac_test_hex(g_manifest_key_a, public_key, sizeof(public_key));
    ac_manifest_envelope_key_id(public_key, key_id);
    AC_CHECK(strcmp(key_id, "56475aa75463474c") == 0);
    AC_CHECK(strcmp(envelope.key_id, key_id) == 0);
}

static void test_manifest_envelope_rotation(void)
{
    const char *const both[] = {g_manifest_key_a, g_manifest_key_b};
    const char *const old_only[] = {g_manifest_key_a};
    AcManifestEnvelope envelope;
    AcTestManifestSink sink;

    memset(&sink, 0, sizeof(sink));
    AC_CHECK(ac_test_verify_manifest(
                 g_manifest_v2_key_b,
                 sizeof(g_manifest_v2_key_b) - 1u,
                 both,
                 2u,
                 1800000000u,
                 7u,
                 &envelope,
                 &sink) == AC_MANIFEST_ENVELOPE_OK);
    AC_CHECK(envelope.sequence == 8u && strcmp(envelope.key_id, "24f6ed6acbfe1009") == 0);

    memset(&sink, 0, sizeof(sink));
    AC_CHECK(ac_test_verify_manifest(
                 g_manifest_v2_key_a,
                 sizeof(g_manifest_v2_key_a) - 1u,
                 both,
                 2u,
                 1800000000u,
                 0u,
                 &envelope,
                 &sink) == AC_MANIFEST_ENVELOPE_OK);

    /* A retired key is removed from the trust set; its successor is unknown. */
    memset(&sink, 0, sizeof(sink));
    AC_CHECK(ac_test_verify_manifest(
                 g_manifest_v2_key_b,
                 sizeof(g_manifest_v2_key_b) - 1u,
                 old_only,
                 1u,
                 1800000000u,
                 0u,
                 &envelope,
                 &sink) == AC_MANIFEST_ENVELOPE_UNKNOWN_KEY);
    AC_CHECK(sink.modules == 0u && envelope.entry_count == 0u);
}

static void test_manifest_envelope_tamper(void)
{
    const char *const keys[] = {g_manifest_key_a};
    const size_t length = sizeof(g_manifest_v2_key_a) - 1u;
    const char *digit = strstr(g_manifest_v2_key_a, "module 2");
    const char *signature = strstr(g_manifest_v2_key_a, "signature ed25519 ");
    char copy[sizeof(g_manifest_v2_key_a)];
    AcManifestEnvelope envelope;
    AcTestManifestSink sink;

    AC_CHECK(digit != NULL && signature != NULL);
    if (digit == NULL || signature == NULL) {
        return;
    }

    memcpy(copy, g_manifest_v2_key_a, sizeof(copy));
    copy[(size_t)(digit - g_manifest_v2_key_a) + 7u] = '3';
    memset(&sink, 0, sizeof(sink));
    AC_CHECK(ac_test_verify_manifest(
                 copy, length, keys, 1u, 1800000000u, 0u, &envelope, &sink) ==
             AC_MANIFEST_ENVELOPE_BAD_SIGNATURE);
    AC_CHECK(sink.modules == 0u);

    memcpy(copy, g_manifest_v2_key_a, sizeof(copy));
    copy[length - 2u] = copy[length - 2u] == '0' ? '1' : '0';
    AC_CHECK(ac_test_verify_manifest(
                 copy, length, keys, 1u, 1800000000u, 0u, &envelope, &sink) ==
             AC_MANIFEST_ENVELOPE_BAD_SIGNATURE);

    /* An uppercase digit is a malformed signature encoding, not a bad signature. */
    memcpy(copy, g_manifest_v2_key_a, sizeof(copy));
    copy[length - 2u] = 'E';
    AC_CHECK(ac_test_verify_manifest(
                 copy, length, keys, 1u, 1800000000u, 0u, &envelope, &sink) ==
             AC_MANIFEST_ENVELOPE_MALFORMED);

    memcpy(copy, g_manifest_v2_key_a, sizeof(copy));
    copy[(size_t)(signature - g_manifest_v2_key_a) + 18u] = '0';
    AC_CHECK(ac_test_verify_manifest(
                 copy, length, keys, 1u, 1800000000u, 0u, &envelope, &sink) ==
             AC_MANIFEST_ENVELOPE_UNKNOWN_KEY);
}

static void test_manifest_envelope_validity(void)
{
    const char *const keys[] = {g_manifest_key_a};
    const size_t length = sizeof(g_manifest_v2_key_a) - 1u;
    AcManifestEnvelope envelope;
    AcTestManifestSink sink;

    memset(&sink, 0, sizeof(sink));
    AC_CHECK(ac_test_verify_manifest(
                 g_manifest_v2_key_a, length, keys, 1u, 1699999999u, 0u, &envelope, &sink) ==
             AC_MANIFEST_ENVELOPE_NOT_YET_VALID);
    AC_CHECK(ac_test_verify_manifest(
                 g_manifest_v2_key_a, length, keys, 1u, 1700000000u, 0u, &envelope, &sink) ==
             AC_MANIFEST_ENVELOPE_OK);
    memset(&sink, 0, sizeof(sink));
    AC_CHECK(ac_test_verify_manifest(
                 g_manifest_v2_key_a, length, keys, 1u, 1900000000u, 0u, &envelope, &sink) ==
             AC_MANIFEST_ENVELOPE_EXPIRED);
    AC_CHECK(ac_test_verify_manifest(
                 g_manifest_v2_key_a, length, keys, 1u, 1800000000u, 8u, &envelope, &sink) ==
             AC_MANIFEST_ENVELOPE_ROLLBACK);
    AC_CHECK(sink.modules == 0u && sink.drivers == 0u);
    AC_CHECK(strcmp(ac_manifest_envelope_status_name(AC_MANIFEST_ENVELOPE_ROLLBACK), "rollback") == 0);
}

static void test_manifest_envelope_malformed(void)
{
    const char *const keys[] = {g_manifest_key_a};
    const size_t length = sizeof(g_manifest_v2_key_a) - 1u;
    char copy[sizeof(g_manifest_v2_key_a) + 1u];
    AcManifestEnvelope envelope;
    AcTestManifestSink sink;

    memset(&sink, 0, sizeof(sink));
    AC_CHECK(ac_test_verify_manifest(
                 g_manifest_v2_noncanonical,
                 sizeof(g_manifest_v2_noncanonical) - 1u,
                 keys,
                 1u,
                 1800000000u,
                 0u,
                 &envelope,
                 &sink) == AC_MANIFEST_ENVELOPE_MALFORMED);
    AC_CHECK(ac_test_verify_manifest(
                 g_manifest_v2_key_a, length - 1u, keys, 1u, 1800000000u, 0u, &envelope, &sink) ==
             AC_MANIFEST_ENVELOPE_MALFORMED);
    AC_CHECK(ac_test_verify_manifest(
                 g_manifest_v2_key_a, 0u, keys, 1u, 1800000000u, 0u, &envelope, &sink) ==
             AC_MANIFEST_ENVELOPE_MALFORMED);
    AC_CHECK(ac_test_verify_manifest(
                 g_manifest_v2_key_a, length, keys, 0u, 1800000000u, 0u, &envelope, &sink) ==
             AC_MANIFEST_ENVELOPE_MALFORMED);

    memcpy(copy, g_manifest_v2_key_a, length);
    copy[14] = '\r';
    AC_CHECK(ac_test_verify_manifest(
                 copy, length, keys, 1u, 1800000000u, 0u, &envelope, &sink) ==
             AC_MANIFEST_ENVELOPE_MALFORMED);

    memset(&sink, 0, sizeof(sink));
    sink.reject_after = 2u;
    AC_CHECK(ac_test_verify_manifest(
                 g_manifest_v2_key_a, length, keys, 1u, 1800000000u, 0u, &envelope, &sink) ==
             AC_MANIFEST_ENVELOPE_ENTRY_REJECTED);
    AC_CHECK(envelope.entry_count == 0u);
}

static void test_manifest_envelope_attributes(void)
{
    const char *const keys[] = {g_manifest_key_a};
    const size_t length = sizeof(g_manifest_v2_attributes) - 1u;
    const char *size_text = strstr(g_manifest_v2_attributes, "size=4096");
    char copy[sizeof(g_manifest_v2_attributes)];
    AcManifestEnvelope envelope;
    AcTestManifestSink sink;

    memset(&sink, 0, sizeof(sink));
    AC_CHECK(ac_test_verify_manifest(
                 g_manifest_v2_attributes, length, keys, 1u, 1800000000u, 9u, &envelope, &sink) ==
             AC_MANIFEST_ENVELOPE_OK);
    AC_CHECK(envelope.entry_count == 4u && sink.modules == 3u && sink.drivers == 1u);

    AC_CHECK(strcmp(sink.entries[0].file_name, "game.exe") == 0);
    AC_CHECK(sink.entries[0].has_size && sink.entries[0].size == 1048576u);
    AC_CHECK(strcmp(sink.entries[0].path, "game.exe") == 0);

    AC_CHECK(sink.entries[1].has_size && sink.entries[1].size == 4096u);
    AC_CHECK(strcmp(sink.entries[1].path, "bin/x64/client.dll") == 0);

    /* No attributes: the entry is constrained by name and digest only. */
    AC_CHECK(sink.entries[2].kind == AC_MANIFEST_ENVELOPE_DRIVER);
    AC_CHECK(!sink.entries[2].has_size && sink.entries[2].size == 0u);
    AC_CHECK(sink.entries[2].path[0] == '\0');

    AC_CHECK(!sink.entries[3].has_size);
    AC_CHECK(strcmp(sink.entries[3].path, "plugins/plugin.dll") == 0);

    /* The attributes are covered by the signature. */
    AC_CHECK(size_text != NULL);
    if (size_text != NULL) {
        memcpy(copy, g_manifest_v2_attributes, sizeof(copy));
        copy[(size_t)(size_text - g_manifest_v2_attributes) + 5u] = '5';
        memset(&sink, 0, sizeof(sink));
        AC_CHECK(ac_test_verify_manifest(
                     copy, length, keys, 1u, 1800000000u, 0u, &envelope, &sink) ==
                 AC_MANIFEST_ENVELOPE_BAD_SIGNATURE);
        AC_CHECK(sink.modules == 0u);
    }
}

/* Renders a parsed entry back into its canonical line. */
static size_t ac_test_render_entry(
    const AcManifestEnvelopeEntry *entry,
    char *output,
    size_t capacity)
{
    char digest[AC_SHA256_HEX_SIZE];
    int written;

    ac_sha256_to_hex(entry->sha256, digest);
    if (entry->kind == AC_MANIFEST_ENVELOPE_PUBLISHER) {
        char subject[AC_MANIFEST_ENVELOPE_SUBJECT_SIZE * 3u];
        size_t in = 0;
        size_t out = 0;

        for (in = 0; entry->subject[in] != '\0' && out + 4u < sizeof(subject); ++in) {
            if (entry->subject[in] == ' ' || entry->subject[in] == '%') {
                subject[out++] = '%';
                subject[out++] = '2';
                subject[out++] = entry->subject[in] == ' ' ? '0' : '5';
            } else {
                subject[out++] = entry->subject[in];
            }
        }
        subject[out] = '\0';
        written = entry->signer_kind == AC_MANIFEST_SIGNER_SHA256
            ? snprintf(output, capacity, "publisher sha256:%s %s", digest, entry->file_name)
            : snprintf(output, capacity, "publisher subject:%s %s", subject, entry->file_name);
        return written > 0 && (size_t)written < capacity ? (size_t)written : 0u;
    }
    written = snprintf(
        output,
        capacity,
        "%s %s %s",
        entry->kind == AC_MANIFEST_ENVELOPE_DRIVER ? "driver" : "module",
        digest,
        entry->file_name);
    if (written > 0 && (size_t)written < capacity && entry->has_size) {
        written += snprintf(
            output + written,
            capacity - (size_t)written,
            " size=%llu",
            (unsigned long long)entry->size);
    }
    if (written > 0 && (size_t)written < capacity && entry->path[0] != '\0') {
        written += snprintf(
            output + written,
            capacity - (size_t)written,
            " path=%s",
            entry->path);
    }
    return written > 0 && (size_t)written < capacity ? (size_t)written : 0u;
}

/* Runs tests/fixtures/manifest_entry_cases.txt, which tests/test_manifest_tool.py
   runs through the Python tool as well. */
static void test_manifest_envelope_entry_grammar(void)
{
    FILE *file = fopen(AC_TEST_SOURCE_DIR "/tests/fixtures/manifest_entry_cases.txt", "rb");
    char line[2048];
    char rendered[2048];
    size_t accepted = 0;
    size_t rejected = 0;
    AcManifestEnvelopeEntry null_entry;

    AC_CHECK(file != NULL);
    if (file == NULL) {
        return;
    }
    while (fgets(line, (int)sizeof(line), file) != NULL) {
        size_t length = strlen(line);
        const char *tab = strchr(line, '\t');
        AcManifestEnvelopeEntry entry;
        size_t entry_length;
        bool parsed;

        if (line[0] == '#') {
            continue;
        }
        AC_CHECK(length != 0 && line[length - 1u] == '\n' && tab != NULL);
        if (length == 0 || line[length - 1u] != '\n' || tab == NULL) {
            break;
        }
        line[--length] = '\0';
        entry_length = length - (size_t)(tab + 1 - line);
        parsed = ac_manifest_envelope_parse_entry(tab + 1, entry_length, &entry);
        if (strncmp(line, "accept\t", 7u) == 0) {
            AC_CHECK(parsed);
            AC_CHECK(ac_test_render_entry(&entry, rendered, sizeof(rendered)) == entry_length);
            AC_CHECK(memcmp(rendered, tab + 1, entry_length) == 0);
            ++accepted;
        } else {
            AC_CHECK(strncmp(line, "reject\t", 7u) == 0);
            AC_CHECK(!parsed);
            AC_CHECK(entry.file_name[0] == '\0' && !entry.has_size && entry.path[0] == '\0');
            AC_CHECK(entry.signer_kind == AC_MANIFEST_SIGNER_NONE && entry.subject[0] == '\0');
            ++rejected;
        }
    }
    AC_CHECK(fclose(file) == 0);
    AC_CHECK(accepted >= 10u && rejected >= 20u);
    AC_CHECK(!ac_manifest_envelope_parse_entry(NULL, 0u, &null_entry));
    AC_CHECK(!ac_manifest_envelope_parse_entry("module", 6u, NULL));
}

/* Publisher entries: module name patterns ('*', '?', ASCII case folding). */
static void test_manifest_publisher_pattern(void)
{
    static const struct {
        const char *pattern;
        const char *name;
        bool expected;
    } cases[] = {
        {"*", "anything.dll", true},
        {"*.dll", "client.dll", true},
        {"*.dll", "CLIENT.DLL", true},
        {"*.DLL", "client.dll", true},
        {"*.dll", "client.exe", false},
        {"*.dll", "client.dll.exe", false},
        {"*.dll", ".dll", true},
        {"vendor_*.dll", "vendor_audio.dll", true},
        {"vendor_*.dll", "Vendor_.dll", true},
        {"vendor_*.dll", "myvendor_audio.dll", false},
        {"acme?.dll", "acme1.dll", true},
        {"acme?.dll", "acme.dll", false},
        {"acme?.dll", "acme12.dll", false},
        {"acme??.dll", "acme12.dll", true},
        {"a*b*c", "aXbYbZc", true},
        {"a*b*c", "aXbYbZ", false},
        {"*a*a*a*a*a*b", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", false},
        {"plugin.dll", "plugin.dll", true},
        {"plugin.dll", "plugin.dl", false},
        {"plugin.dll", "plugin.dlll", false},
        /* '?' is one character, not one byte; non-ASCII is not case folded. */
        {"\xc3\xa9?.dll", "\xc3\xa9\xc3\xa9.dll", true},
        {"?.dll", "\xc3\xa9.dll", true},
        {"??.dll", "\xc3\xa9.dll", false},
        {"\xc3\xa9.dll", "\xc3\x89.dll", false},
        {"**", "", true},
        {"?", "", false},
    };
    size_t index;

    for (index = 0; index < sizeof(cases) / sizeof(cases[0]); ++index) {
        const bool matched = ac_manifest_pattern_match(cases[index].pattern, cases[index].name);
        if (matched != cases[index].expected) {
            (void)fprintf(stderr, "pattern %s, name %s\n", cases[index].pattern, cases[index].name);
        }
        AC_CHECK(matched == cases[index].expected);
    }
    AC_CHECK(!ac_manifest_pattern_match(NULL, "a"));
    AC_CHECK(!ac_manifest_pattern_match("*", NULL));
}

/* Publisher entries: signer by certificate SHA-256 or exact subject. */
static void test_manifest_publisher_signer(void)
{
    static const char thumbprint_line[] =
        "publisher sha256:"
        "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff vendor_*.dll";
    static const char subject_line[] = "publisher subject:100%25%20Acme,%20Inc. *.dll";
    AcManifestEnvelopeEntry thumbprint;
    AcManifestEnvelopeEntry subject;
    AcManifestEnvelopeEntry module;
    AcManifestSigner signer;
    size_t index;

    AC_CHECK(ac_manifest_envelope_parse_entry(
        thumbprint_line, sizeof(thumbprint_line) - 1u, &thumbprint));
    AC_CHECK(thumbprint.kind == AC_MANIFEST_ENVELOPE_PUBLISHER);
    AC_CHECK(thumbprint.signer_kind == AC_MANIFEST_SIGNER_SHA256);
    AC_CHECK(strcmp(thumbprint.file_name, "vendor_*.dll") == 0);
    AC_CHECK(thumbprint.subject[0] == '\0' && !thumbprint.has_size);
    AC_CHECK(ac_manifest_envelope_parse_entry(subject_line, sizeof(subject_line) - 1u, &subject));
    AC_CHECK(subject.signer_kind == AC_MANIFEST_SIGNER_SUBJECT);
    AC_CHECK(strcmp(subject.subject, "100% Acme, Inc.") == 0);
    AC_CHECK(strcmp(subject.file_name, "*.dll") == 0);

    memset(&signer, 0, sizeof(signer));
    for (index = 0; index < AC_SHA256_DIGEST_SIZE; ++index) {
        signer.certificate_sha256[index] = (uint8_t)((index % 16u) * 0x11u);
    }
    (void)snprintf(signer.subject, sizeof(signer.subject), "%s", "100% Acme, Inc.");
    AC_CHECK(ac_manifest_signer_matches(&thumbprint, &signer));
    AC_CHECK(ac_manifest_signer_matches(&subject, &signer));

    /* Another certificate with the same name matches only the subject rule. */
    signer.certificate_sha256[31] ^= 1u;
    AC_CHECK(!ac_manifest_signer_matches(&thumbprint, &signer));
    AC_CHECK(ac_manifest_signer_matches(&subject, &signer));

    /* Subjects compare exactly: case, spacing and prefixes all matter. */
    (void)snprintf(signer.subject, sizeof(signer.subject), "%s", "100% ACME, Inc.");
    AC_CHECK(!ac_manifest_signer_matches(&subject, &signer));
    (void)snprintf(signer.subject, sizeof(signer.subject), "%s", "100% Acme, Inc. Evil");
    AC_CHECK(!ac_manifest_signer_matches(&subject, &signer));
    signer.subject[0] = '\0';
    AC_CHECK(!ac_manifest_signer_matches(&subject, &signer));

    /* Only publisher entries name a signer. */
    module = thumbprint;
    module.kind = AC_MANIFEST_ENVELOPE_MODULE;
    module.signer_kind = AC_MANIFEST_SIGNER_NONE;
    AC_CHECK(!ac_manifest_signer_matches(&module, &signer));
    AC_CHECK(!ac_manifest_signer_matches(NULL, &signer));
    AC_CHECK(!ac_manifest_signer_matches(&thumbprint, NULL));
}

/* JSON Lines logger shared by the Linux and macOS collectors. The tests write
 * into the CTest working directory under names unique to each case. */

#define AC_TEST_TIMESTAMP "2026-01-02T03:04:05.006Z"
#define AC_TEST_CHAIN_MARKER ",\"chain\":\""

typedef struct AcTestChainState {
    uint8_t chain[AC_SHA256_DIGEST_SIZE];
    uint64_t next_seq;
    size_t lines;
    size_t segment_markers;
    size_t placeholders;
} AcTestChainState;

static void ac_test_jsonl_seed(uint8_t seed[AC_SHA256_DIGEST_SIZE])
{
    ac_sha256("portable-jsonl-seed", 19u, seed);
}

static void ac_test_chain_start(
    AcTestChainState *state,
    const uint8_t chain[AC_SHA256_DIGEST_SIZE])
{
    memset(state, 0, sizeof(*state));
    memcpy(state->chain, chain, sizeof(state->chain));
}

static char *ac_test_read_file(const char *path, size_t *length_out)
{
    FILE *file = fopen(path, "rb");
    char *buffer = NULL;
    size_t length = 0;
    size_t capacity = 0;

    *length_out = 0;
    if (file == NULL) {
        return NULL;
    }
    for (;;) {
        size_t received;

        if (capacity - length < 1024u) {
            char *grown = (char *)realloc(buffer, capacity + 65536u + 1u);
            if (grown == NULL) {
                free(buffer);
                (void)fclose(file);
                return NULL;
            }
            buffer = grown;
            capacity += 65536u;
        }
        {
            const size_t requested = capacity - length;

            received = fread(buffer + length, 1u, requested, file);
            if (received > requested) {
                received = requested;
            }
            length += received;
            /* A short read means end of file or an error: never read again. */
            if (received < requested) {
                break;
            }
        }
    }
    (void)fclose(file);
    if (buffer == NULL || length > capacity) {
        free(buffer);
        return NULL;
    }
    buffer[length] = '\0';
    *length_out = length;
    return buffer;
}

static bool ac_test_file_exists(const char *path)
{
    FILE *file = fopen(path, "rb");

    if (file == NULL) {
        return false;
    }
    (void)fclose(file);
    return true;
}

static void ac_test_remove_generations(const char *path, unsigned int generations)
{
    char rotated[256];
    unsigned int index;

    (void)remove(path);
    for (index = 1; index <= generations; ++index) {
        (void)snprintf(rotated, sizeof(rotated), "%s.%u", path, index);
        (void)remove(rotated);
    }
}

/*
 * Re-derives chain[i] = SHA256(chain[i-1] || body[i]) and the sequence of
 * every line, as tools/verify_log.py does. The state carries over to the next
 * file so that generations can be checked oldest first.
 */
static bool ac_test_verify_jsonl_file(const char *path, AcTestChainState *state)
{
    const size_t marker_length = strlen(AC_TEST_CHAIN_MARKER);
    const size_t hex_length = AC_SHA256_HEX_SIZE - 1u;
    size_t length = 0;
    char *content = ac_test_read_file(path, &length);
    char *cursor = content;
    bool ok = content != NULL && length > 0 && content[length - 1u] == '\n';

    while (ok && cursor < content + length) {
        char *end = strchr(cursor, '\n');
        char *suffix = NULL;
        char *search = cursor;
        char expected_hex[AC_SHA256_HEX_SIZE];
        AcSha256 hash;
        uint64_t sequence;

        if (end == NULL || strncmp(cursor, "{\"seq\":", 7u) != 0) {
            ok = false;
            break;
        }
        *end = '\0';
        while ((search = strstr(search, AC_TEST_CHAIN_MARKER)) != NULL) {
            suffix = search;
            ++search;
        }
        if (suffix == NULL || strlen(suffix) != marker_length + hex_length + 2u ||
            strcmp(suffix + marker_length + hex_length, "\"}") != 0) {
            ok = false;
            break;
        }

        ac_sha256_init(&hash);
        ac_sha256_update(&hash, state->chain, sizeof(state->chain));
        ac_sha256_update(&hash, cursor, (size_t)(suffix - cursor));
        ac_sha256_final(&hash, state->chain);
        ac_sha256_to_hex(state->chain, expected_hex);
        sequence = (uint64_t)strtoull(cursor + 7, NULL, 10);
        if (strncmp(suffix + marker_length, expected_hex, hex_length) != 0 ||
            (state->next_seq != 0 && sequence != state->next_seq)) {
            ok = false;
            break;
        }
        state->next_seq = sequence + 1u;
        if (strstr(cursor, "\"event\":\"log_segment_opened\"") != NULL &&
            strstr(cursor, "\"reason\":\"size_limit\"") != NULL) {
            ++state->segment_markers;
        }
        if (strstr(cursor,
                   "\"details\":{\"dropped\":true,\"reason\":\"details_too_large\"}") !=
            NULL) {
            ++state->placeholders;
        }
        ++state->lines;
        cursor = end + 1;
    }

    free(content);
    return ok;
}

/* Reads the chain value recorded on the last line of a file. */
static bool ac_test_last_chain(const char *path, uint8_t chain[AC_SHA256_DIGEST_SIZE])
{
    size_t length = 0;
    char *content = ac_test_read_file(path, &length);
    const char *search = content;
    const char *last = NULL;
    size_t index;

    while (search != NULL && (search = strstr(search, AC_TEST_CHAIN_MARKER)) != NULL) {
        last = search + strlen(AC_TEST_CHAIN_MARKER);
        ++search;
    }
    if (last == NULL || strlen(last) < 2u * AC_SHA256_DIGEST_SIZE) {
        free(content);
        return false;
    }
    for (index = 0; index < AC_SHA256_DIGEST_SIZE; ++index) {
        chain[index] = (uint8_t)((ac_test_nibble(last[index * 2u]) << 4u) |
                                 ac_test_nibble(last[index * 2u + 1u]));
    }
    free(content);
    return true;
}

static void test_jsonl_log_chain(void)
{
    static const char first_line[] =
        "{\"seq\":1,\"timestamp\":\"" AC_TEST_TIMESTAMP "\",\"severity\":\"info\","
        "\"event\":\"log_segment_opened\",\"pid\":0,\"details\":{\"schema\":5},"
        "\"chain\":\"";
    const char *path = "portable-jsonl-chain.jsonl";
    AcJsonlLogger logger;
    AcTestChainState state;
    uint8_t seed[AC_SHA256_DIGEST_SIZE];
    size_t length = 0;
    char *content;

    ac_test_remove_generations(path, 1u);
    ac_test_jsonl_seed(seed);
    AC_CHECK(!ac_jsonl_logger_open(&logger, "", 4096u, 0u, 0u, false, seed));
    AC_CHECK(!ac_jsonl_logger_open(&logger, path, 64u, 0u, 0u, false, seed));
    AC_CHECK(!ac_jsonl_logger_open(&logger, path, 4096u, 0u, 65u, false, seed));
    AC_CHECK(!ac_jsonl_logger_open(
        &logger, "portable-missing-directory/log.jsonl", 4096u, 0u, 0u, false, seed));

    AC_CHECK(ac_jsonl_logger_open(&logger, path, 4096u, 0u, 5u, false, seed));
    ac_jsonl_logger_emit(
        &logger, AC_TEST_TIMESTAMP, "info", "log_segment_opened", 0, "{\"schema\":5}");
    ac_jsonl_logger_emit(&logger, AC_TEST_TIMESTAMP, "high", "ev\"il\n\xff", -1, NULL);
    ac_jsonl_logger_emit(
        &logger, AC_TEST_TIMESTAMP, "info", "agent_stopped", 42, "{\"scans\":1}");
    AC_CHECK(logger.sequence == 3u);
    AC_CHECK(logger.write_failures == 0u);
    AC_CHECK(logger.truncated_lines == 0u);
    ac_jsonl_logger_close(&logger);

    ac_test_chain_start(&state, seed);
    AC_CHECK(ac_test_verify_jsonl_file(path, &state));
    AC_CHECK(state.lines == 3u && state.next_seq == 4u);

    content = ac_test_read_file(path, &length);
    AC_CHECK(content != NULL);
    if (content != NULL) {
        AC_CHECK(strncmp(content, first_line, sizeof(first_line) - 1u) == 0);
        AC_CHECK(strstr(content,
                        "\"event\":\"ev\\\"il\\n\\ufffd\",\"pid\":-1,\"details\":{}") !=
                 NULL);
        free(content);
    }

    /* Reopening appends to the existing file and measures its size. */
    AC_CHECK(ac_jsonl_logger_open(&logger, path, 4096u, 0u, 5u, false, seed));
    AC_CHECK(logger.bytes_written == (uint64_t)length);
    ac_jsonl_logger_close(&logger);
    ac_jsonl_logger_close(&logger);
    ac_test_remove_generations(path, 1u);
}

static void test_jsonl_log_placeholder(void)
{
    const char *path = "portable-jsonl-placeholder.jsonl";
    AcJsonlLogger logger;
    AcTestChainState state;
    uint8_t seed[AC_SHA256_DIGEST_SIZE];
    char details[2048];
    char long_event[1024];

    ac_test_remove_generations(path, 1u);
    ac_test_jsonl_seed(seed);
    memset(details, 'a', sizeof(details));
    details[0] = '"';
    details[sizeof(details) - 2u] = '"';
    details[sizeof(details) - 1u] = '\0';
    memset(long_event, '"', sizeof(long_event) - 1u);
    long_event[sizeof(long_event) - 1u] = '\0';

    AC_CHECK(ac_jsonl_logger_open(&logger, path, 1024u, 0u, 0u, false, seed));
    ac_jsonl_logger_emit(&logger, AC_TEST_TIMESTAMP, "info", "first", 1, "{}");
    ac_jsonl_logger_emit(&logger, AC_TEST_TIMESTAMP, "medium", "oversized", 2, details);
    /* The escaped event name is bounded, so the placeholder always fits. */
    ac_jsonl_logger_emit(&logger, AC_TEST_TIMESTAMP, "medium", long_event, 3, details);
    ac_jsonl_logger_emit(&logger, AC_TEST_TIMESTAMP, "info", "last", 4, "{}");
    AC_CHECK(logger.sequence == 4u);
    AC_CHECK(logger.truncated_lines == 2u);
    AC_CHECK(logger.write_failures == 0u);
    ac_jsonl_logger_close(&logger);

    ac_test_chain_start(&state, seed);
    AC_CHECK(ac_test_verify_jsonl_file(path, &state));
    AC_CHECK(state.lines == 4u && state.next_seq == 5u);
    AC_CHECK(state.placeholders == 2u);
    ac_test_remove_generations(path, 1u);
}

static void test_jsonl_log_write_failure(void)
{
    const char *path = "portable-jsonl-write-failure.jsonl";
    AcJsonlLogger logger;
    AcTestChainState state;
    uint8_t seed[AC_SHA256_DIGEST_SIZE];
    FILE *writable;

    ac_test_remove_generations(path, 1u);
    ac_test_jsonl_seed(seed);
    AC_CHECK(ac_jsonl_logger_open(&logger, path, 4096u, 0u, 0u, false, seed));
    ac_jsonl_logger_emit(&logger, AC_TEST_TIMESTAMP, "info", "kept", 1, "{}");

    /* A stream opened for reading rejects writes like a full disk would. */
    writable = logger.file;
    logger.file = fopen(path, "rb");
    AC_CHECK(logger.file != NULL);
    ac_jsonl_logger_emit(&logger, AC_TEST_TIMESTAMP, "info", "lost", 1, "{}");
    AC_CHECK(logger.write_failures == 1u);
    AC_CHECK(logger.sequence == 2u);
    if (logger.file != NULL) {
        (void)fclose(logger.file);
    }

    /* Without a stream the logger reopens the path and resumes. */
    logger.file = NULL;
    ac_jsonl_logger_emit(&logger, AC_TEST_TIMESTAMP, "info", "resumed", 1, "{}");
    AC_CHECK(logger.write_failures == 1u);
    AC_CHECK(logger.sequence == 3u);
    ac_jsonl_logger_close(&logger);
    (void)fclose(writable);

    /* The lost record leaves a gap that the failure counter accounts for. */
    ac_test_chain_start(&state, seed);
    AC_CHECK(!ac_test_verify_jsonl_file(path, &state));
    AC_CHECK(state.lines == 1u);
    ac_test_remove_generations(path, 1u);
}

static void test_jsonl_log_rotation(void)
{
    const char *path = "portable-jsonl-rotation.jsonl";
    char rotated[128];
    AcJsonlLogger logger;
    AcTestChainState state;
    uint8_t seed[AC_SHA256_DIGEST_SIZE];
    uint8_t head[AC_SHA256_DIGEST_SIZE];
    unsigned int index;
    unsigned int generation;

    ac_test_remove_generations(path, 64u);
    ac_test_jsonl_seed(seed);

    /* Every generation retained: the whole history verifies from the seed. */
    AC_CHECK(ac_jsonl_logger_open(&logger, path, 4096u, 600u, 64u, false, seed));
    ac_jsonl_logger_emit(
        &logger, AC_TEST_TIMESTAMP, "info", "log_segment_opened", 0, "{\"schema\":5}");
    for (index = 0; index < 20u; ++index) {
        ac_jsonl_logger_emit(
            &logger, AC_TEST_TIMESTAMP, "info", "scan_completed", 7, "{\"scan_id\":1}");
        AC_CHECK(logger.bytes_written < 600u + 512u);
    }
    AC_CHECK(logger.write_failures == 0u);
    ac_jsonl_logger_close(&logger);

    generation = 0;
    for (;;) {
        (void)snprintf(rotated, sizeof(rotated), "%s.%u", path, generation + 1u);
        if (!ac_test_file_exists(rotated)) {
            break;
        }
        ++generation;
    }
    AC_CHECK(generation >= 3u);
    ac_test_chain_start(&state, seed);
    for (index = generation; index > 0u; --index) {
        (void)snprintf(rotated, sizeof(rotated), "%s.%u", path, index);
        AC_CHECK(ac_test_verify_jsonl_file(rotated, &state));
    }
    AC_CHECK(ac_test_verify_jsonl_file(path, &state));
    AC_CHECK(state.segment_markers == generation);
    AC_CHECK(state.next_seq == 22u + generation);
    ac_test_remove_generations(path, 64u);

    /* Two generations retained: older segments are deleted, the rest chain. */
    AC_CHECK(ac_jsonl_logger_open(&logger, path, 4096u, 600u, 2u, false, seed));
    for (index = 0; index < 40u; ++index) {
        ac_jsonl_logger_emit(&logger, AC_TEST_TIMESTAMP, "info", "tick", 1, "{}");
    }
    ac_jsonl_logger_close(&logger);
    AC_CHECK(ac_test_file_exists("portable-jsonl-rotation.jsonl.2"));
    AC_CHECK(!ac_test_file_exists("portable-jsonl-rotation.jsonl.3"));
    AC_CHECK(ac_test_last_chain("portable-jsonl-rotation.jsonl.2", head));
    ac_test_chain_start(&state, head);
    AC_CHECK(ac_test_verify_jsonl_file("portable-jsonl-rotation.jsonl.1", &state));
    AC_CHECK(ac_test_verify_jsonl_file(path, &state));
    AC_CHECK(state.segment_markers == 2u);
    AC_CHECK(state.next_seq > 40u);
    ac_test_remove_generations(path, 64u);

    /* No generations: the active file is truncated, sequence continues. */
    AC_CHECK(ac_jsonl_logger_open(&logger, path, 4096u, 600u, 0u, false, seed));
    for (index = 0; index < 20u; ++index) {
        ac_jsonl_logger_emit(&logger, AC_TEST_TIMESTAMP, "info", "tick", 1, "{}");
        AC_CHECK(logger.bytes_written < 600u + 512u);
    }
    AC_CHECK(logger.sequence > 20u);
    AC_CHECK(logger.write_failures == 0u);
    ac_jsonl_logger_close(&logger);
    AC_CHECK(!ac_test_file_exists("portable-jsonl-rotation.jsonl.1"));
    {
        size_t length = 0;
        char *content = ac_test_read_file(path, &length);
        const char *newline = content != NULL ? strchr(content, '\n') : NULL;
        const char *marker =
            content != NULL ? strstr(content, "\"reason\":\"size_limit\"") : NULL;

        AC_CHECK(content != NULL && strncmp(content, "{\"seq\":", 7u) == 0);
        AC_CHECK(strtoull(content != NULL ? content + 7 : "0", NULL, 10) > 1u);
        AC_CHECK(marker != NULL && newline != NULL && marker < newline);
        free(content);
    }
    ac_test_remove_generations(path, 64u);
}

static AcAttestedManifestFormat ac_test_manifest_format(const char *name)
{
    static const AcAttestedManifestFormat formats[] = {
        AC_ATTESTED_MANIFEST_V1,
        AC_ATTESTED_MANIFEST_V2
    };
    size_t index;

    for (index = 0; index < sizeof(formats) / sizeof(formats[0]); ++index) {
        if (strcmp(name, ac_attested_manifest_format_name(formats[index])) == 0) {
            return formats[index];
        }
    }
    AC_CHECK(strcmp(name, "none") == 0);
    return AC_ATTESTED_MANIFEST_NONE;
}

/* Runs tests/fixtures/attestation_response_cases.txt, which
   tests/test_transport.py runs through the receiver as well. */
static void test_attestation_response_vectors(void)
{
    FILE *file = fopen(
        AC_TEST_SOURCE_DIR "/tests/fixtures/attestation_response_cases.txt", "rb");
    char line[1024];
    char long_version[257];
    uint8_t digest[AC_SHA256_DIGEST_SIZE];
    AcAttestationResponseInput input;
    size_t cases = 0;

    AC_CHECK(file != NULL);
    if (file == NULL) {
        return;
    }
    memset(line, 0, sizeof(line));
    while (fgets(line, (int)sizeof(line), file) != NULL) {
        size_t length = strlen(line);
        char *fields[12];
        char *cursor;
        size_t count = 0;
        char hex[AC_SHA256_HEX_SIZE];

        if (line[0] == '#') {
            continue;
        }
        AC_CHECK(length != 0 && line[length - 1u] == '\n');
        if (length == 0 || line[length - 1u] != '\n') {
            break;
        }
        line[length - 1u] = '\0';
        cursor = line;
        while (cursor != NULL && count < sizeof(fields) / sizeof(fields[0])) {
            fields[count++] = cursor;
            cursor = strchr(cursor, ' ');
            if (cursor != NULL) {
                *cursor++ = '\0';
            }
        }
        AC_CHECK(cursor == NULL && count == sizeof(fields) / sizeof(fields[0]));
        if (count != sizeof(fields) / sizeof(fields[0])) {
            break;
        }

        memset(&input, 0, sizeof(input));
        ac_test_hex(fields[0], input.challenge_id, sizeof(input.challenge_id));
        ac_test_hex(fields[1], input.nonce, sizeof(input.nonce));
        ac_test_hex(fields[2], input.session_id, sizeof(input.session_id));
        input.collector_version = fields[3];
        ac_test_hex(fields[4], input.collector_build_id, sizeof(input.collector_build_id));
        ac_test_hex(fields[5], input.file_sha256, sizeof(input.file_sha256));
        ac_test_hex(
            fields[6],
            input.observed_mapped_sha256,
            sizeof(input.observed_mapped_sha256));
        input.manifest_format = ac_test_manifest_format(fields[7]);
        if (strcmp(fields[8], "-") != 0) {
            input.manifest_sequence = strtoull(fields[8], NULL, 10);
        }
        if (strcmp(fields[9], "-") != 0) {
            ac_test_hex(fields[9], input.manifest_build_id, sizeof(input.manifest_build_id));
        }
        if (strcmp(fields[10], "-") != 0) {
            ac_test_hex(fields[10], input.manifest_sha256, sizeof(input.manifest_sha256));
        }
        AC_CHECK(ac_attestation_response(&input, digest));
        ac_sha256_to_hex(digest, hex);
        AC_CHECK(strcmp(hex, fields[11]) == 0);
        ++cases;
    }
    AC_CHECK(fclose(file) == 0);
    AC_CHECK(cases == 4u);

    /* The version length is one byte. */
    memset(&input, 0, sizeof(input));
    memset(long_version, 'v', sizeof(long_version) - 1u);
    long_version[sizeof(long_version) - 1u] = '\0';
    AC_CHECK(!ac_attestation_response(&input, digest));
    input.collector_version = "";
    AC_CHECK(!ac_attestation_response(&input, digest));
    input.collector_version = long_version;
    AC_CHECK(!ac_attestation_response(&input, digest));
    input.collector_version = long_version + 1;
    AC_CHECK(ac_attestation_response(&input, digest));
}

typedef void (*AcPortableTestFunction)(void);

typedef struct AcPortableTestCase {
    const char *name;
    AcPortableTestFunction function;
} AcPortableTestCase;

static const AcPortableTestCase g_test_cases[] = {
    {"sha256_vectors", test_sha256_vectors},
    {"sha256_streaming", test_sha256_streaming},
    {"json_escaping", test_json_escaping},
    {"json_escaping_utf8", test_json_escaping_utf8},
    {"fnv1a", test_fnv1a},
    {"range_index", test_range_index},
    {"range_index_merges_overlaps", test_range_index_merges_overlaps},
    {"range_index_many_entries", test_range_index_many_entries},
    {"range_index_rejects_wraparound", test_range_index_rejects_wraparound},
    {"schedule_delay_bounds", test_schedule_delay_bounds},
    {"schedule_permutation", test_schedule_permutation},
    {"schedule_singleton", test_schedule_singleton},
    {"schedule_large_counts", test_schedule_large_counts},
    {"schedule_fair_windows", test_schedule_fair_windows},
    {"dedup_suppresses_repeats", test_dedup_suppresses_repeats},
    {"dedup_zero_interval", test_dedup_never_repeats_with_zero_interval},
    {"dedup_saturation", test_dedup_fails_open_when_saturated},
    {"pe_parse_valid", test_pe_parses_valid_image},
    {"pe_materialize_rebase", test_pe_materializes_and_rebases_section},
    {"pe_mask_imports", test_pe_masks_import_tables},
    {"pe_iat_slots", test_pe_enumerates_iat_slots},
    {"pe_malformed_bounds", test_pe_rejects_malformed_input_without_overrun},
    {"pe_rejects_non_pe", test_pe_rejects_non_pe_and_unsupported},
    {"pe_relocation_bounds", test_pe_relocation_block_loop_is_bounded},
    {"pe_metadata_msvc_x64", test_pe_metadata_msvc_x64},
    {"pe_metadata_msvc_x86", test_pe_metadata_msvc_x86},
    {"pe_metadata_mingw_tls", test_pe_metadata_mingw_tls},
    {"pe_metadata_hostile", test_pe_metadata_hostile},
    {"pe_loader_slot_mask", test_pe_loader_slot_mask},
    {"pe_materialize_range", test_pe_materialize_range},
    {"pe_find_difference", test_pe_find_difference},
    {"pe_hotpatch_contract", test_pe_hotpatch_contract},
    {"pe_loader_simulation", test_pe_loader_simulation},
    {"sha512_vectors", test_sha512_vectors},
    {"ed25519_rfc8032", test_ed25519_rfc8032},
    {"ed25519_malleability", test_ed25519_rejects_malleable_scalar},
    {"manifest_envelope_valid", test_manifest_envelope_valid},
    {"manifest_envelope_rotation", test_manifest_envelope_rotation},
    {"manifest_envelope_tamper", test_manifest_envelope_tamper},
    {"manifest_envelope_validity", test_manifest_envelope_validity},
    {"manifest_envelope_malformed", test_manifest_envelope_malformed},
    {"manifest_envelope_attributes", test_manifest_envelope_attributes},
    {"manifest_envelope_entry_grammar", test_manifest_envelope_entry_grammar},
    {"manifest_publisher_pattern", test_manifest_publisher_pattern},
    {"manifest_publisher_signer", test_manifest_publisher_signer},
    {"jsonl_log_chain", test_jsonl_log_chain},
    {"jsonl_log_placeholder", test_jsonl_log_placeholder},
    {"jsonl_log_write_failure", test_jsonl_log_write_failure},
    {"jsonl_log_rotation", test_jsonl_log_rotation},
    {"attestation_response_vectors", test_attestation_response_vectors}
};

int main(int argc, char **argv)
{
    size_t index;

    if (argc != 2) {
        fprintf(stderr, "usage: %s <test-case>\n", argv[0]);
        return 2;
    }

    for (index = 0;
         index < sizeof(g_test_cases) / sizeof(g_test_cases[0]);
         ++index) {
        const AcPortableTestCase *test_case = &g_test_cases[index];

        if (strcmp(argv[1], test_case->name) != 0) {
            continue;
        }

        g_failures = 0;
        test_case->function();

        if (g_failures != 0) {
            fprintf(
                stderr,
                "%d check(s) failed in portable.%s\n",
                g_failures,
                test_case->name);
            return 1;
        }

        printf("portable.%s passed\n", test_case->name);
        return 0;
    }

    fprintf(stderr, "unknown portable test case: %s\n", argv[1]);
    return 2;
}
