/*
 * Differential fuzzer for the two interval sets the collectors rely on:
 *  - AcRangeIndex (ranges.c), which decides whether executable memory lies
 *    inside a known module; a wrong "contained" hides injected code;
 *  - AcPeMask (pe.c), the RVA ranges excluded from integrity comparison; a
 *    wrong "covered" hides a patch.
 *
 * Input is a stream of operations (add, query, finalize, clear) on both sets.
 * Every answer is compared with a brute-force model over the ranges that were
 * added, and the finalized layouts are checked to be sorted and disjoint.
 */

#include "fuzz_common.h"
#include "pe.h"
#include "ranges.h"

#include <string.h>

#define AC_FUZZ_MAX_RANGES 256u

typedef struct AcFuzzRange {
    uint64_t base;
    uint64_t end; /* exclusive */
} AcFuzzRange;

typedef struct AcFuzzModel {
    AcFuzzRange items[AC_FUZZ_MAX_RANGES];
    size_t count;
} AcFuzzModel;

/* True when [base, end) lies inside the union of the model's ranges. */
static bool ac_fuzz_model_covers(const AcFuzzModel *model, uint64_t base, uint64_t end)
{
    uint64_t cursor = base;

    while (cursor < end) {
        bool advanced = false;
        size_t index;

        for (index = 0; index < model->count; ++index) {
            if (model->items[index].base <= cursor && cursor < model->items[index].end) {
                cursor = model->items[index].end;
                advanced = true;
            }
        }
        if (!advanced) {
            return false;
        }
    }
    return true;
}

/* Pick boundary-heavy values: small, near the top of the space, or raw. */
static uint64_t ac_fuzz_value(AcFuzzReader *reader, uint8_t shape, uint64_t top)
{
    switch (shape & 3u) {
        case 0:
            return ac_fuzz_read(reader, 1);
        case 1:
            return ac_fuzz_read(reader, 2);
        case 2:
            return top - ac_fuzz_read(reader, 1);
        default:
            return ac_fuzz_read(reader, 8) & top;
    }
}

static void ac_fuzz_check_range_index(const AcRangeIndex *index, const AcFuzzModel *model)
{
    size_t item;

    AC_FUZZ_CHECK(index->count <= model->count);
    for (item = 0; item < index->count; ++item) {
        AC_FUZZ_CHECK(index->items[item].base < index->items[item].end);
        if (item > 0) {
            /* Overlapping and touching ranges must have been merged. */
            AC_FUZZ_CHECK(index->items[item - 1u].end < index->items[item].base);
        }
        AC_FUZZ_CHECK(ac_fuzz_model_covers(
            model, index->items[item].base, index->items[item].end));
    }
}

static void ac_fuzz_check_mask(const AcPeMask *mask, const AcFuzzModel *model)
{
    size_t item;

    AC_FUZZ_CHECK(mask->count <= model->count);
    for (item = 0; item < mask->count; ++item) {
        AC_FUZZ_CHECK(mask->items[item].start <= mask->items[item].end);
        if (item > 0) {
            AC_FUZZ_CHECK(mask->items[item - 1u].end < mask->items[item].start);
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static AcFuzzModel range_model;
    static AcFuzzModel mask_model;
    AcFuzzReader reader;
    AcRangeIndex index;
    AcPeMask mask;

    if (size > 4096u) {
        return 0;
    }

    ac_fuzz_reader_init(&reader, data, size);
    ac_range_index_init(&index);
    ac_pe_mask_init(&mask);
    range_model.count = 0;
    mask_model.count = 0;

    while (!ac_fuzz_reader_done(&reader)) {
        const uint8_t op = (uint8_t)ac_fuzz_read(&reader, 1);
        const uint8_t shape = (uint8_t)ac_fuzz_read(&reader, 1);

        switch (op % 6u) {
            case 0: { /* add to the range index */
                const uintptr_t base = (uintptr_t)ac_fuzz_value(&reader, shape, UINTPTR_MAX);
                const size_t length = (size_t)ac_fuzz_value(&reader, (uint8_t)(shape >> 2), SIZE_MAX);
                const bool valid = length != 0 && (uintptr_t)length <= UINTPTR_MAX - base;
                bool added;

                if (range_model.count == AC_FUZZ_MAX_RANGES) {
                    break;
                }
                added = ac_range_index_add(&index, base, length);
                AC_FUZZ_CHECK(added == valid);
                AC_FUZZ_CHECK(!index.finalized || !added);
                if (added) {
                    range_model.items[range_model.count].base = base;
                    range_model.items[range_model.count].end = (uint64_t)base + length;
                    ++range_model.count;
                }
                break;
            }
            case 1: { /* query the range index */
                const uintptr_t base = (uintptr_t)ac_fuzz_value(&reader, shape, UINTPTR_MAX);
                const size_t length = (size_t)ac_fuzz_value(&reader, (uint8_t)(shape >> 2), SIZE_MAX);
                const bool valid = length != 0 && (uintptr_t)length <= UINTPTR_MAX - base;
                const bool contained = ac_range_index_contains(&index, base, length);
                bool expected = false;

                if (valid && index.finalized && index.count != 0) {
                    expected = ac_fuzz_model_covers(&range_model, base, (uint64_t)base + length);
                }
                AC_FUZZ_CHECK(contained == expected);
                break;
            }
            case 2: { /* add to the PE mask; ends past 2^32 - 1 are clamped */
                const uint32_t rva = (uint32_t)ac_fuzz_value(&reader, shape, UINT32_MAX);
                const uint32_t length = (uint32_t)ac_fuzz_value(&reader, (uint8_t)(shape >> 2), UINT32_MAX);
                bool added;
                uint64_t end;

                if (mask_model.count == AC_FUZZ_MAX_RANGES) {
                    break;
                }
                added = ac_pe_mask_add(&mask, rva, length);
                AC_FUZZ_CHECK(added == (length != 0));
                if (added) {
                    end = (uint64_t)rva + length;
                    if (end > UINT32_MAX) {
                        end = UINT32_MAX;
                    }
                    mask_model.items[mask_model.count].base = rva;
                    mask_model.items[mask_model.count].end = end;
                    ++mask_model.count;
                }
                break;
            }
            case 3: { /* query the PE mask */
                const uint32_t rva = (uint32_t)ac_fuzz_value(&reader, shape, UINT32_MAX);
                bool expected = false;

                if (mask.finalized && mask.count != 0) {
                    expected = ac_fuzz_model_covers(&mask_model, rva, (uint64_t)rva + 1u);
                }
                AC_FUZZ_CHECK(ac_pe_mask_covers(&mask, rva) == expected);
                break;
            }
            case 4: /* finalize both */
                ac_range_index_finalize(&index);
                ac_pe_mask_finalize(&mask);
                AC_FUZZ_CHECK(index.finalized && mask.finalized);
                ac_fuzz_check_range_index(&index, &range_model);
                ac_fuzz_check_mask(&mask, &mask_model);
                break;
            default: /* clear one of them */
                if ((shape & 1u) != 0) {
                    ac_range_index_clear(&index);
                    range_model.count = 0;
                    AC_FUZZ_CHECK(!ac_range_index_contains(&index, 0, 1));
                } else {
                    ac_pe_mask_clear(&mask);
                    mask_model.count = 0;
                    AC_FUZZ_CHECK(!ac_pe_mask_covers(&mask, 0));
                }
                break;
        }
    }

    /* Every original range must be reported as contained once finalized. */
    ac_range_index_finalize(&index);
    ac_pe_mask_finalize(&mask);
    {
        size_t item;

        for (item = 0; item < range_model.count; ++item) {
            AC_FUZZ_CHECK(ac_range_index_contains(
                &index,
                (uintptr_t)range_model.items[item].base,
                (size_t)(range_model.items[item].end - range_model.items[item].base)));
        }
        for (item = 0; item < mask_model.count; ++item) {
            if (mask_model.items[item].base < mask_model.items[item].end) {
                AC_FUZZ_CHECK(ac_pe_mask_covers(&mask, (uint32_t)mask_model.items[item].base));
                AC_FUZZ_CHECK(ac_pe_mask_covers(&mask, (uint32_t)(mask_model.items[item].end - 1u)));
            }
        }
    }

    ac_pe_mask_free(&mask);
    ac_range_index_free(&index);
    return 0;
}
