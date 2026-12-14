/*
 * Fuzzes the PE parser with the call sequence the integrity baseline and the
 * attestation report use on module files read from disk (integrity.c,
 * attestation.c): parse, mask the import tables, materialize every section
 * into a buffer of exactly its virtual size, apply base relocations, then
 * mask and zero. Running it under ASan proves no step reads outside the file
 * or writes outside the section buffer.
 *
 * It then parses the runtime metadata (load configuration, TLS and exception
 * directories), masks the loader-written slots, reconstructs every control
 * table with ac_pe_materialize_range, and runs the hot-patch matcher over
 * windows taken from the input, as integrity.c does for each finding.
 *
 * Invariants:
 *  - every RVA the parser translates maps to an offset inside the file;
 *  - every control table and loader slot lies inside SizeOfImage, and table
 *    and slot counts stay within their fixed bounds;
 *  - a reconstructed range has exactly the requested size, and its masked
 *    bytes are zero after ac_pe_mask_zero;
 *  - a hot-patch match lies inside its window, its padding is 0xCC or 0x90,
 *    and the observed bytes carry the E9 ... EB F9 pattern;
 *  - every IAT slot reported by ac_pe_for_each_iat_slot is readable;
 *  - an export table reported as present lies inside SizeOfImage;
 *  - after ac_pe_mask_zero every masked byte of a section is zero.
 */

#include "fuzz_common.h"
#include "pe.h"

#include <string.h>

#define AC_FUZZ_MAX_SECTION_BYTES (1u << 20)

typedef struct AcFuzzIatState {
    const AcPeImage *image;
    size_t slots;
} AcFuzzIatState;

static bool ac_fuzz_visit_iat(void *user, uint32_t slot_rva, bool delay_load)
{
    AcFuzzIatState *state = (AcFuzzIatState *)user;
    const uint32_t entry_size = state->image->is_64bit ? 8u : 4u;
    uint32_t offset = 0;

    (void)delay_load;
    AC_FUZZ_CHECK(ac_pe_rva_to_offset(state->image, slot_rva, &offset));
    AC_FUZZ_CHECK((uint64_t)offset + entry_size <= state->image->size);
    ++state->slots;
    return state->slots < 4096u;
}

static void ac_fuzz_check_rva(const AcPeImage *image, uint32_t rva)
{
    uint32_t offset = 0;
    uint32_t value = 0;

    if (ac_pe_rva_to_offset(image, rva, &offset)) {
        AC_FUZZ_CHECK(offset < image->size);
    }
    if (ac_pe_read_u32_rva(image, rva, &value)) {
        AC_FUZZ_CHECK(ac_pe_rva_to_offset(image, rva, &offset));
        AC_FUZZ_CHECK((uint64_t)offset + 4u <= image->size);
    }
}

/* Every byte of the window that the finalized mask covers must be zero. */
static void ac_fuzz_check_zeroed(
    const AcPeMask *mask,
    const uint8_t *buffer,
    uint32_t window_rva,
    uint32_t window_size)
{
    const uint64_t window_end = (uint64_t)window_rva + window_size;
    size_t item;

    for (item = 0; item < mask->count; ++item) {
        const uint64_t start = mask->items[item].start;
        const uint64_t end = mask->items[item].end;
        uint64_t byte;

        if (end <= window_rva || start >= window_end) {
            continue;
        }
        if (start < end) {
            AC_FUZZ_CHECK(ac_pe_mask_covers(mask, (uint32_t)start));
        }
        for (byte = start > window_rva ? start : window_rva;
             byte < end && byte < window_end;
             ++byte) {
            AC_FUZZ_CHECK(buffer[byte - window_rva] == 0);
        }
    }
}

static void ac_fuzz_materialize(
    const AcPeImage *image,
    uint32_t rva,
    uint32_t length,
    int64_t delta,
    AcPeMask *mask,
    uint32_t *budget)
{
    uint8_t *buffer;

    if (length == 0 || length > AC_FUZZ_MAX_SECTION_BYTES || length > *budget) {
        return;
    }
    *budget -= length;
    buffer = (uint8_t *)malloc(length);
    AC_FUZZ_CHECK(buffer != NULL);
    if (ac_pe_materialize_range(image, rva, length, delta, buffer, mask) == AC_PE_OK) {
        ac_pe_mask_finalize(mask);
        ac_pe_mask_zero(mask, buffer, rva, length);
        ac_fuzz_check_zeroed(mask, buffer, rva, length);
    }
    free(buffer);
}

static void ac_fuzz_runtime_metadata(
    const AcPeImage *image,
    int64_t delta,
    AcPeMask *mask,
    uint32_t *budget)
{
    static AcPeRuntimeMetadata metadata;
    uint32_t index;

    AC_FUZZ_CHECK(ac_pe_parse_runtime_metadata(image, &metadata) == AC_PE_OK);
    AC_FUZZ_CHECK(metadata.table_count <= AC_PE_MAX_CONTROL_TABLES);
    AC_FUZZ_CHECK(metadata.slot_count <= AC_PE_MAX_LOADER_SLOTS);
    AC_FUZZ_CHECK(strcmp(ac_pe_status_name(metadata.load_config_status), "unknown") != 0);
    AC_FUZZ_CHECK(strcmp(ac_pe_status_name(metadata.tls_status), "unknown") != 0);
    AC_FUZZ_CHECK(strcmp(ac_pe_status_name(metadata.exception_status), "unknown") != 0);

    for (index = 0; index < metadata.slot_count; ++index) {
        const AcPeLoaderSlot *slot = &metadata.slots[index];

        AC_FUZZ_CHECK(slot->width == 4u || slot->width == 8u);
        AC_FUZZ_CHECK((uint64_t)slot->rva + slot->width <= image->size_of_image);
        AC_FUZZ_CHECK(strcmp(ac_pe_slot_name(slot->kind), "none") != 0);
    }
    (void)ac_pe_mask_loader_slots(&metadata, mask);

    for (index = 0; index < metadata.table_count; ++index) {
        const AcPeControlTable *table = &metadata.tables[index];

        AC_FUZZ_CHECK(table->size != 0);
        AC_FUZZ_CHECK((uint64_t)table->rva + table->size <= image->size_of_image);
        AC_FUZZ_CHECK(table->invalid_entries <= table->validated_entries);
        AC_FUZZ_CHECK(table->validated_entries <= AC_PE_MAX_VALIDATED_ENTRIES);
        AC_FUZZ_CHECK(strcmp(ac_pe_table_name(table->kind), "none") != 0);
        ac_fuzz_materialize(image, table->rva, table->size, delta, mask, budget);
    }

    /* A range chosen by the input itself: headers, gaps and section edges. */
    if (image->size_of_image > 1u) {
        const uint32_t rva = image->entry_point % image->size_of_image;
        const uint32_t room = image->size_of_image - rva;

        ac_fuzz_materialize(image, rva, room < 0x2000u ? room : 0x2000u, delta, mask, budget);
    }
}

/* Splits the input into an expected and an observed window. */
static void ac_fuzz_hotpatch(const uint8_t *data, size_t size)
{
    AcPeHotpatch patch;
    const uint32_t length = (uint32_t)(size / 2u < 64u ? size / 2u : 64u);
    const uint8_t *expected = data;
    const uint8_t *observed = data + length;
    uint32_t first = 0;
    uint32_t last = 0;

    if (length == 0) {
        return;
    }
    if (ac_pe_find_difference(expected, observed, length, &first, &last)) {
        AC_FUZZ_CHECK(first <= last && last < length);
        AC_FUZZ_CHECK(expected[first] != observed[first]);
        AC_FUZZ_CHECK(expected[last] != observed[last]);
    }
    if (ac_pe_match_hotpatch(expected, observed, length, 0x1000u, &patch)) {
        const uint32_t entry = patch.entry_rva - 0x1000u;
        const uint32_t padding = patch.padding_rva - 0x1000u;

        AC_FUZZ_CHECK(padding + AC_PE_HOTPATCH_PADDING == entry);
        AC_FUZZ_CHECK(entry + AC_PE_HOTPATCH_ENTRY <= length);
        AC_FUZZ_CHECK(patch.padding_byte == 0xccu || patch.padding_byte == 0x90u);
        AC_FUZZ_CHECK(observed[padding] == 0xe9u);
        AC_FUZZ_CHECK(observed[entry] == 0xebu && observed[entry + 1u] == 0xf9u);
        (void)ac_pe_hotpatch_target(&patch, 0x140000000ull, true);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static AcPeImage image;
    AcFuzzIatState iat;
    AcPeMask mask;
    AcPeStatus status;
    uint32_t export_table = 0;
    uint32_t export_count = 0;
    int64_t delta;
    uint16_t index;
    /* Bytes materialized per input, so header-declared sizes cannot stall the run. */
    uint32_t budget = AC_FUZZ_MAX_SECTION_BYTES * 4u;

    if (size > 4u * 1024u * 1024u) {
        return 0;
    }

    status = ac_pe_parse(data, size, &image);
    AC_FUZZ_CHECK(strcmp(ac_pe_status_name(status), "unknown") != 0);
    if (status != AC_PE_OK) {
        return 0;
    }
    AC_FUZZ_CHECK(image.section_count <= AC_PE_MAX_SECTIONS);

    for (index = 0; index < AC_PE_DIRECTORY_COUNT; ++index) {
        ac_fuzz_check_rva(&image, image.directories[index].rva);
    }
    ac_fuzz_check_rva(&image, image.entry_point);

    iat.image = &image;
    iat.slots = 0;
    AC_FUZZ_CHECK(ac_pe_for_each_iat_slot(&image, ac_fuzz_visit_iat, &iat) == AC_PE_OK);

    if (ac_pe_export_functions(&image, &export_table, &export_count) == AC_PE_OK &&
        export_count != 0) {
        AC_FUZZ_CHECK(export_table != 0);
        AC_FUZZ_CHECK((uint64_t)export_table + (uint64_t)export_count * 4u <= image.size_of_image);
    }

    ac_pe_mask_init(&mask);
    (void)ac_pe_mask_import_tables(&image, &mask);

    /* Rebase to a fixed load address, as a module loaded elsewhere would be. */
    delta = (int64_t)(UINT64_C(0x0000000140000000) - image.image_base);
    if (delta == 0) {
        delta = 0x10000;
    }

    for (index = 0; index < image.section_count; ++index) {
        const AcPeSection *section = &image.sections[index];
        uint8_t *buffer;
        uint32_t byte;

        ac_fuzz_check_rva(&image, section->virtual_address);
        if (section->virtual_size != 0) {
            const AcPeSection *found =
                ac_pe_find_section_by_rva(&image, section->virtual_address);
            AC_FUZZ_CHECK(found != NULL);
            AC_FUZZ_CHECK(section->virtual_address - found->virtual_address < found->virtual_size);
        }
        if (section->raw_size != 0) {
            AC_FUZZ_CHECK((uint64_t)section->raw_offset + section->raw_size <= size);
        }

        if (section->virtual_size == 0 || section->virtual_size > AC_FUZZ_MAX_SECTION_BYTES ||
            section->virtual_size > budget) {
            continue;
        }
        budget -= section->virtual_size;
        if (section->raw_size < section->virtual_size) {
            (void)ac_pe_mask_add(
                &mask,
                section->virtual_address + section->raw_size,
                section->virtual_size - section->raw_size);
        }

        /* Exactly virtual_size bytes, as integrity.c allocates. */
        buffer = (uint8_t *)malloc(section->virtual_size);
        AC_FUZZ_CHECK(buffer != NULL);
        if (ac_pe_materialize_section(&image, section, buffer, section->virtual_size) == AC_PE_OK) {
            const uint32_t copied = section->raw_size < section->virtual_size
                ? section->raw_size
                : section->virtual_size;

            AC_FUZZ_CHECK(copied == 0 || memcmp(buffer, data + section->raw_offset, copied) == 0);
            for (byte = copied; byte < section->virtual_size; ++byte) {
                AC_FUZZ_CHECK(buffer[byte] == 0);
            }

            (void)ac_pe_apply_relocations(&image, section, buffer, delta, &mask);

            ac_pe_mask_finalize(&mask);
            ac_pe_mask_zero(&mask, buffer, section->virtual_address, section->virtual_size);
            ac_fuzz_check_zeroed(&mask, buffer, section->virtual_address, section->virtual_size);
        }
        free(buffer);
    }

    ac_fuzz_runtime_metadata(&image, delta, &mask, &budget);
    ac_fuzz_hotpatch(data, size);

    ac_pe_mask_free(&mask);
    return 0;
}
