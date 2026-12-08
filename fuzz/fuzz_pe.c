/*
 * Fuzzes the PE parser with the call sequence the integrity baseline and the
 * attestation report use on module files read from disk (integrity.c,
 * attestation.c): parse, mask the import tables, materialize every section
 * into a buffer of exactly its virtual size, apply base relocations, then
 * mask and zero. Running it under ASan proves no step reads outside the file
 * or writes outside the section buffer.
 *
 * Invariants:
 *  - every RVA the parser translates maps to an offset inside the file;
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

    ac_pe_mask_free(&mask);
    return 0;
}
