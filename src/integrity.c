#include "ac.h"

#include <bcrypt.h>
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#define AC_INTEGRITY_HEX_PREVIEW 16u
#define AC_INTEGRITY_UNAVAILABLE_RETRY_SCANS 12u

typedef struct AcFileIdentity {
    uint64_t size;
    uint64_t write_time;
    uint64_t file_index;
    uint32_t volume_serial;
} AcFileIdentity;

typedef struct AcIatCollector {
    uint32_t *slots;
    uint8_t *delay_flags;
    uint32_t count;
    uint32_t capacity;
    bool failed;
} AcIatCollector;

static void ac_bytes_to_hex(const uint8_t *bytes, size_t length, char *output)
{
    static const char alphabet[] = "0123456789abcdef";
    size_t index;

    for (index = 0; index < length; ++index) {
        output[index * 2u] = alphabet[(bytes[index] >> 4) & 0x0fu];
        output[index * 2u + 1u] = alphabet[bytes[index] & 0x0fu];
    }
    output[length * 2u] = '\0';
}

static bool ac_file_identity_from_handle(HANDLE file, AcFileIdentity *identity)
{
    BY_HANDLE_FILE_INFORMATION information;

    if (identity == NULL ||
        !GetFileInformationByHandle(file, &information)) {
        return false;
    }

    identity->size =
        ((uint64_t)information.nFileSizeHigh << 32) |
        (uint64_t)information.nFileSizeLow;
    identity->write_time =
        ((uint64_t)information.ftLastWriteTime.dwHighDateTime << 32) |
        (uint64_t)information.ftLastWriteTime.dwLowDateTime;
    identity->file_index =
        ((uint64_t)information.nFileIndexHigh << 32) |
        (uint64_t)information.nFileIndexLow;
    identity->volume_serial = information.dwVolumeSerialNumber;
    return true;
}

static bool ac_file_identity_equal(
    const AcFileIdentity *left,
    const AcFileIdentity *right)
{
    return left->size == right->size &&
           left->write_time == right->write_time &&
           left->file_index == right->file_index &&
           left->volume_serial == right->volume_serial;
}

static bool ac_query_file_identity(
    const wchar_t *path,
    AcFileIdentity *identity)
{
    HANDLE file;
    bool ok;

    file = CreateFileW(
        path,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        NULL);
    if (file == INVALID_HANDLE_VALUE) {
        return false;
    }
    ok = ac_file_identity_from_handle(file, identity);
    CloseHandle(file);
    return ok;
}

static bool ac_read_file_bounded(
    const wchar_t *path,
    uint64_t limit,
    uint8_t **data_out,
    size_t *size_out,
    AcFileIdentity *identity_out,
    uint8_t digest_out[AC_SHA256_DIGEST_SIZE])
{
    HANDLE file;
    LARGE_INTEGER size;
    AcFileIdentity before;
    AcFileIdentity after;
    uint8_t *buffer;
    uint64_t total = 0;

    if (path == NULL || data_out == NULL || size_out == NULL ||
        identity_out == NULL || digest_out == NULL) {
        return false;
    }
    *data_out = NULL;
    *size_out = 0;

    file = CreateFileW(
        path,
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN,
        NULL);
    if (file == INVALID_HANDLE_VALUE) {
        return false;
    }

    if (!GetFileSizeEx(file, &size) ||
        !ac_file_identity_from_handle(file, &before) ||
        size.QuadPart <= 0 ||
        (uint64_t)size.QuadPart > limit ||
        (uint64_t)size.QuadPart > (uint64_t)SIZE_MAX) {
        CloseHandle(file);
        return false;
    }

    buffer = (uint8_t *)malloc((size_t)size.QuadPart);
    if (buffer == NULL) {
        CloseHandle(file);
        return false;
    }

    while (total < (uint64_t)size.QuadPart) {
        const uint64_t remaining = (uint64_t)size.QuadPart - total;
        const DWORD chunk = remaining > 0x100000ull ? 0x100000u : (DWORD)remaining;
        DWORD read_bytes = 0;

        if (!ReadFile(file, buffer + total, chunk, &read_bytes, NULL) ||
            read_bytes == 0) {
            free(buffer);
            CloseHandle(file);
            return false;
        }
        total += read_bytes;
    }

    if (!ac_file_identity_from_handle(file, &after) ||
        !ac_file_identity_equal(&before, &after) ||
        after.size != total) {
        free(buffer);
        CloseHandle(file);
        return false;
    }

    ac_sha256(buffer, (size_t)total, digest_out);
    CloseHandle(file);
    *data_out = buffer;
    *size_out = (size_t)total;
    *identity_out = after;
    return true;
}

void ac_integrity_cache_init(AcIntegrityCache *cache)
{
    if (cache == NULL) {
        return;
    }
    cache->items = NULL;
    cache->count = 0;
    cache->capacity = 0;
    cache->bytes_allocated = 0;
}

static void ac_integrity_sections_release(
    _In_reads_(section_count) AcIntegritySection *sections,
    size_t section_count)
{
    size_t index;

    for (index = 0; index < section_count; ++index) {
        /* The section array is zero-initialized, and section_count advances
           only after block_hashes is assigned. MSVC does not propagate that
           invariant through the cache release path. */
#if defined(_MSC_VER)
#pragma warning(suppress : 6001)
#endif
        free(sections[index].block_hashes);
    }
}

static void ac_integrity_baseline_release(AcIntegrityBaseline *baseline)
{
    if (baseline == NULL) {
        return;
    }

    if (baseline->sections != NULL) {
        ac_integrity_sections_release(
            baseline->sections,
            baseline->section_count);
    }
    free(baseline->sections);
    free(baseline->export_rvas);
    free(baseline->iat_slot_rvas);
    free(baseline->iat_delay_load);
    ac_pe_mask_free(&baseline->mask);

    baseline->sections = NULL;
    baseline->section_count = 0;
    baseline->export_rvas = NULL;
    baseline->export_count = 0;
    baseline->iat_slot_rvas = NULL;
    baseline->iat_delay_load = NULL;
    baseline->iat_slot_count = 0;
    baseline->allocated_bytes = 0;
    memset(&baseline->runtime, 0, sizeof(baseline->runtime));
    memset(baseline->slot_expected, 0, sizeof(baseline->slot_expected));
    baseline->ready = false;
}

void ac_integrity_cache_free(AcIntegrityCache *cache)
{
    size_t index;

    if (cache == NULL) {
        return;
    }

    for (index = 0; index < cache->count; ++index) {
        ac_integrity_baseline_release(&cache->items[index]);
    }
    free(cache->items);
    ac_integrity_cache_init(cache);
}

static AcIntegrityBaseline *ac_integrity_lookup(
    AcIntegrityCache *cache,
    const AcModule *module,
    uint64_t path_hash)
{
    size_t index;

    for (index = 0; index < cache->count; ++index) {
        AcIntegrityBaseline *baseline = &cache->items[index];

        if (baseline->path_hash == path_hash &&
            baseline->base == module->base &&
            _wcsicmp(baseline->path, module->path) == 0) {
            return baseline;
        }
    }
    return NULL;
}

static AcIntegrityBaseline *ac_integrity_allocate(
    AcIntegrityCache *cache,
    const AcModule *module,
    uint64_t path_hash)
{
    AcIntegrityBaseline *baseline;

    if (cache->count >= AC_INTEGRITY_MAX_BASELINES) {
        return NULL;
    }

    if (cache->count == cache->capacity) {
        const size_t capacity = cache->capacity == 0 ? 64u : cache->capacity * 2u;
        AcIntegrityBaseline *items;

        if (capacity > SIZE_MAX / sizeof(AcIntegrityBaseline)) {
            return NULL;
        }
        items = (AcIntegrityBaseline *)realloc(
            cache->items,
            capacity * sizeof(AcIntegrityBaseline));
        if (items == NULL) {
            return NULL;
        }
        cache->items = items;
        cache->capacity = capacity;
    }

    baseline = &cache->items[cache->count];
    memset(baseline, 0, sizeof(*baseline));
    ac_pe_mask_init(&baseline->mask);
    baseline->base = module->base;
    baseline->path_hash = path_hash;
    (void)wcsncpy_s(
        baseline->path,
        sizeof(baseline->path) / sizeof(baseline->path[0]),
        module->path,
        _TRUNCATE);
    ++cache->count;
    return baseline;
}

static void ac_integrity_mark_unavailable(
    AcIntegrityBaseline *baseline,
    const char *reason)
{
    ac_integrity_baseline_release(baseline);
    ac_pe_mask_init(&baseline->mask);
    baseline->unavailable = true;
    baseline->unavailable_reason = reason;
}

static bool ac_integrity_collect_iat_slot(void *user, uint32_t slot_rva, bool delay_load)
{
    AcIatCollector *collector = (AcIatCollector *)user;

    (void)delay_load;

    if (collector->count >= AC_INTEGRITY_MAX_IAT_SLOTS) {
        return false;
    }

    if (collector->count == collector->capacity) {
        const uint32_t capacity = collector->capacity == 0 ? 64u : collector->capacity * 2u;
        uint32_t *slots = (uint32_t *)malloc(
            (size_t)capacity * sizeof(uint32_t));
        uint8_t *delay_flags = (uint8_t *)malloc(
            (size_t)capacity * sizeof(uint8_t));

        if (slots == NULL || delay_flags == NULL) {
            free(slots);
            free(delay_flags);
            collector->failed = true;
            return false;
        }
        if (collector->count > 0) {
            memcpy(
                slots,
                collector->slots,
                (size_t)collector->count * sizeof(uint32_t));
            memcpy(
                delay_flags,
                collector->delay_flags,
                (size_t)collector->count * sizeof(uint8_t));
        }
        free(collector->slots);
        free(collector->delay_flags);
        collector->slots = slots;
        collector->delay_flags = delay_flags;
        collector->capacity = capacity;
    }

    if (collector->slots == NULL || collector->delay_flags == NULL ||
        collector->count >= collector->capacity) {
        collector->failed = true;
        return false;
    }
    collector->slots[collector->count] = slot_rva;
    collector->delay_flags[collector->count] = delay_load ? 1u : 0u;
    ++collector->count;
    return true;
}

/* Hashes a reconstructed range into 4 KiB SHA-256 blocks. Masked bytes are
   zeroed first, exactly as the comparison zeroes them in observed memory. */
static bool ac_integrity_hash_blocks(
    AcContext *context,
    AcIntegrityBaseline *baseline,
    AcIntegritySection *target,
    const uint8_t *materialized)
{
    uint32_t block_count;
    uint32_t block;

    block_count = target->size / AC_INTEGRITY_BLOCK_SIZE;
    if (target->size % AC_INTEGRITY_BLOCK_SIZE != 0) {
        ++block_count;
    }
    target->block_count = block_count;
    target->block_hashes = (uint8_t *)malloc(
        (size_t)block_count * AC_SHA256_DIGEST_SIZE);
    if (target->block_hashes == NULL) {
        return false;
    }

    for (block = 0; block < block_count; ++block) {
        const uint32_t offset = block * AC_INTEGRITY_BLOCK_SIZE;
        uint32_t remaining;
        uint32_t length;

        if (offset >= target->size) {
            break;
        }
        remaining = target->size - offset;
        length = remaining < AC_INTEGRITY_BLOCK_SIZE
            ? remaining
            : AC_INTEGRITY_BLOCK_SIZE;

        if (length == 0 || length > AC_INTEGRITY_BLOCK_SIZE ||
            (uint64_t)offset + length > target->size) {
            break;
        }

        (void)memcpy_s(
            context->integrity_expected,
            AC_INTEGRITY_BLOCK_SIZE,
            materialized + offset,
            length);
        ac_pe_mask_zero(
            &baseline->mask,
            context->integrity_expected,
            target->rva + offset,
            length);
        ac_sha256(
            context->integrity_expected,
            length,
            target->block_hashes + (size_t)block * AC_SHA256_DIGEST_SIZE);
    }

    if (block != block_count) {
        free(target->block_hashes);
        target->block_hashes = NULL;
        return false;
    }
    return true;
}

static bool ac_integrity_range_overlaps_executable(
    const AcPeImage *image,
    uint32_t rva,
    uint32_t size)
{
    const uint64_t end = (uint64_t)rva + size;
    uint16_t index;

    for (index = 0; index < image->section_count; ++index) {
        const AcPeSection *section = &image->sections[index];
        const uint64_t section_end =
            (uint64_t)section->virtual_address + section->virtual_size;

        if (ac_pe_section_is_executable(section) &&
            section->virtual_address < end &&
            rva < section_end) {
            return true;
        }
    }
    return false;
}

/* Stores the relocated on-disk value of every loader-written function
   pointer, so a scan can tell "never written" from "redirected". */
static void ac_integrity_capture_slots(
    AcIntegrityBaseline *baseline,
    const AcPeImage *image,
    int64_t delta)
{
    uint32_t index;

    for (index = 0;
         index < baseline->runtime.slot_count && index < AC_PE_MAX_LOADER_SLOTS;
         ++index) {
        const AcPeLoaderSlot *slot = &baseline->runtime.slots[index];
        uint8_t bytes[8] = {0};
        AcPeMask scratch;
        uint64_t value = 0;
        uint32_t byte;

        baseline->slot_expected[index] = 0;
        if (!slot->function_pointer || slot->width > sizeof(bytes)) {
            continue;
        }
        ac_pe_mask_init(&scratch);
        if (ac_pe_materialize_range(image, slot->rva, slot->width, delta, bytes, &scratch) ==
            AC_PE_OK) {
            for (byte = 0; byte < slot->width; ++byte) {
                value |= (uint64_t)bytes[byte] << (8u * byte);
            }
            baseline->slot_expected[index] = value;
        }
        ac_pe_mask_free(&scratch);
    }
}

/* Rebuilds the expected in-memory bytes of every executable section, and of
   every read-only control table the loader and runtime consult, from the
   file on disk, normalising the differences the loader legitimately
   introduces, and stores one SHA-256 per block.

   Mask ordering note: loader slots and import tables are masked before any
   range is hashed. Relocation and unbacked-range entries are always inside
   the range being processed, and control tables that touch an executable
   section are skipped (the section comparison covers them), so hashing a
   range with a mask that is only partially populated for later ranges is
   safe. */
static bool ac_integrity_build_baseline(
    AcContext *context,
    AcIntegrityBaseline *baseline,
    const AcModule *module)
{
    uint8_t *file_data = NULL;
    size_t file_size = 0;
    AcFileIdentity identity;
    uint8_t file_digest[AC_SHA256_DIGEST_SIZE];
    AcPeImage image;
    AcPeStatus status;
    int64_t delta;
    uint32_t index;
    size_t section_capacity;
    bool ok = true;

    if (!ac_read_file_bounded(
            module->path,
            context->policy.integrity_max_file_bytes,
            &file_data,
            &file_size,
            &identity,
            file_digest)) {
        ac_integrity_mark_unavailable(baseline, "file_unreadable_or_too_large");
        return false;
    }

    status = ac_pe_parse(file_data, file_size, &image);
    if (status != AC_PE_OK) {
        free(file_data);
        ac_integrity_mark_unavailable(baseline, ac_pe_status_name(status));
        return false;
    }

    baseline->file_size = file_size;
    baseline->file_time = identity.write_time;
    baseline->file_index = identity.file_index;
    baseline->volume_serial = identity.volume_serial;
    memcpy(baseline->file_sha256, file_digest, sizeof(baseline->file_sha256));
    baseline->size_of_image = image.size_of_image;
    baseline->is_64bit = image.is_64bit;
    delta = (int64_t)((uint64_t)module->base - image.image_base);

    if (ac_pe_mask_import_tables(&image, &baseline->mask) != AC_PE_OK) {
        free(file_data);
        ac_integrity_mark_unavailable(baseline, "import_table_malformed");
        return false;
    }

    /* Per-directory problems are reported as anomalies, not as an
       unavailable module: the sections can still be validated. */
    (void)ac_pe_parse_runtime_metadata(&image, &baseline->runtime);
    if (ac_pe_mask_loader_slots(&baseline->runtime, &baseline->mask) != AC_PE_OK) {
        free(file_data);
        ac_integrity_mark_unavailable(baseline, "out_of_memory");
        return false;
    }
    ac_integrity_capture_slots(baseline, &image, delta);

    section_capacity = (size_t)image.section_count + baseline->runtime.table_count;
    baseline->sections = (AcIntegritySection *)calloc(
        section_capacity == 0 ? 1u : section_capacity,
        sizeof(AcIntegritySection));
    if (baseline->sections == NULL) {
        free(file_data);
        ac_integrity_mark_unavailable(baseline, "out_of_memory");
        return false;
    }
    baseline->allocated_bytes =
        (uint64_t)section_capacity * sizeof(AcIntegritySection);

    for (index = 0; index < image.section_count && ok; ++index) {
        const AcPeSection *section = &image.sections[index];
        AcIntegritySection *target;
        uint8_t *materialized;

        if (!ac_pe_section_is_executable(section) || section->virtual_size == 0) {
            continue;
        }
        if (section->virtual_size > context->policy.integrity_max_file_bytes) {
            continue;
        }

        /* Bytes with no file backing are produced at runtime, not by the file. */
        if (section->raw_size < section->virtual_size) {
            (void)ac_pe_mask_add(
                &baseline->mask,
                section->virtual_address + section->raw_size,
                section->virtual_size - section->raw_size);
        }

        materialized = (uint8_t *)malloc(section->virtual_size);
        if (materialized == NULL) {
            ok = false;
            break;
        }

        if (ac_pe_materialize_section(
                &image,
                section,
                materialized,
                section->virtual_size) != AC_PE_OK) {
            free(materialized);
            continue;
        }

        if (ac_pe_apply_relocations(
                &image,
                section,
                materialized,
                delta,
                &baseline->mask) != AC_PE_OK) {
            free(materialized);
            ok = false;
            break;
        }

        ac_pe_mask_finalize(&baseline->mask);

        target = &baseline->sections[baseline->section_count];
        memcpy(target->name, section->name, AC_PE_SECTION_NAME_SIZE);
        target->rva = section->virtual_address;
        target->size = section->virtual_size;
        target->table = AC_PE_TABLE_NONE;
        target->entry_size = 0;
        if (!ac_integrity_hash_blocks(context, baseline, target, materialized)) {
            free(materialized);
            ok = false;
            break;
        }

        baseline->allocated_bytes +=
            (uint64_t)target->block_count * AC_SHA256_DIGEST_SIZE;
        ++baseline->section_count;
        free(materialized);
    }

    for (index = 0; index < baseline->runtime.table_count && ok; ++index) {
        const AcPeControlTable *table = &baseline->runtime.tables[index];
        const AcPeSection *container;
        AcIntegritySection *target;
        uint8_t *materialized;
        AcPeStatus table_status;

        if (table->size == 0 ||
            table->size > context->policy.integrity_max_file_bytes ||
            baseline->section_count >= section_capacity ||
            ac_integrity_range_overlaps_executable(&image, table->rva, table->size)) {
            continue;
        }

        materialized = (uint8_t *)malloc(table->size);
        if (materialized == NULL) {
            ok = false;
            break;
        }
        table_status = ac_pe_materialize_range(
            &image,
            table->rva,
            table->size,
            delta,
            materialized,
            &baseline->mask);
        if (table_status != AC_PE_OK) {
            free(materialized);
            if (table_status == AC_PE_ERR_NO_MEMORY) {
                ok = false;
                break;
            }
            continue;
        }
        ac_pe_mask_finalize(&baseline->mask);

        target = &baseline->sections[baseline->section_count];
        container = ac_pe_find_section_by_rva(&image, table->rva);
        if (container != NULL) {
            memcpy(target->name, container->name, AC_PE_SECTION_NAME_SIZE);
        } else {
            target->name[0] = '\0';
        }
        target->rva = table->rva;
        target->size = table->size;
        target->table = table->kind;
        target->entry_size = table->entry_size;
        if (!ac_integrity_hash_blocks(context, baseline, target, materialized)) {
            free(materialized);
            ok = false;
            break;
        }
        baseline->allocated_bytes +=
            (uint64_t)target->block_count * AC_SHA256_DIGEST_SIZE;
        ++baseline->section_count;
        free(materialized);
    }

    if (ok) {
        AcIatCollector collector;

        memset(&collector, 0, sizeof(collector));
        (void)ac_pe_for_each_iat_slot(&image, ac_integrity_collect_iat_slot, &collector);
        if (collector.failed) {
            free(collector.slots);
            free(collector.delay_flags);
        } else {
            baseline->iat_slot_rvas = collector.slots;
            baseline->iat_delay_load = collector.delay_flags;
            baseline->iat_slot_count = collector.count;
            baseline->allocated_bytes +=
                (uint64_t)collector.count *
                (sizeof(uint32_t) + sizeof(uint8_t));
        }
    }

    if (ok) {
        uint32_t export_rva = 0;
        uint32_t export_count = 0;

        if (ac_pe_export_functions(&image, &export_rva, &export_count) == AC_PE_OK &&
            export_count > 0 && export_count <= AC_INTEGRITY_MAX_EXPORTS) {
            baseline->export_rvas = (uint32_t *)malloc(
                (size_t)export_count * sizeof(uint32_t));
            if (baseline->export_rvas != NULL) {
                uint32_t entry;

                for (entry = 0; entry < export_count; ++entry) {
                    uint32_t value = 0;

                    if (!ac_pe_read_u32_rva(
                            &image,
                            export_rva + entry * 4u,
                            &value)) {
                        break;
                    }
                    baseline->export_rvas[entry] = value;
                }
                if (entry == export_count) {
                    baseline->export_table_rva = export_rva;
                    baseline->export_count = export_count;
                    baseline->allocated_bytes +=
                        (uint64_t)export_count * sizeof(uint32_t);
                } else {
                    free(baseline->export_rvas);
                    baseline->export_rvas = NULL;
                }
            }
        }
    }

    free(file_data);

    if (!ok) {
        ac_integrity_mark_unavailable(baseline, "out_of_memory");
        return false;
    }

    ac_pe_mask_finalize(&baseline->mask);
    baseline->allocated_bytes +=
        (uint64_t)baseline->mask.capacity * sizeof(AcPeRange);
    if (baseline->allocated_bytes >
        context->policy.integrity_baseline_budget_bytes -
            (context->integrity.bytes_allocated >
                    context->policy.integrity_baseline_budget_bytes
                ? context->policy.integrity_baseline_budget_bytes
                : context->integrity.bytes_allocated)) {
        ac_integrity_mark_unavailable(baseline, "baseline_budget_exceeded");
        return false;
    }
    context->integrity.bytes_allocated += baseline->allocated_bytes;
    baseline->ready = true;
    baseline->unavailable = false;
    return true;
}

static void ac_integrity_report_module_event(
    AcContext *context,
    DWORD pid,
    AcSeverity severity,
    const char *event,
    const AcIntegrityBaseline *baseline,
    uint64_t scan_id,
    const char *extra_json,
    AcScanStats *stats)
{
    AcDedupDecision decision;
    char path_utf8[MAX_PATH * 3];
    char escaped_path[MAX_PATH * 6];
    /* Room for the module path plus an extra payload that may itself carry
       an escaped path (module_hotpatch_observed), so snprintf never cuts a
       record into invalid JSON. */
    char details[MAX_PATH * 12 + AC_MANIFEST_CONSTRAINT_JSON_SIZE + 2048];
    uint64_t fingerprint;

    if (!ac_wide_to_utf8(baseline->path, path_utf8, sizeof(path_utf8))) {
        (void)strcpy_s(path_utf8, sizeof(path_utf8), "<path-conversion-failed>");
    }

    fingerprint = ac_fnv1a64_text(AC_FNV1A64_OFFSET, event);
    fingerprint = ac_fnv1a64_text_ci(fingerprint, path_utf8);
    fingerprint = ac_fnv1a64_text(fingerprint, extra_json != NULL ? extra_json : "");
    ac_dedup_observe(&context->dedup, fingerprint, scan_id, GetTickCount64(), &decision);
    if (!decision.emit) {
        ++stats->suppressed;
        return;
    }

    (void)ac_json_escape(path_utf8, escaped_path, sizeof(escaped_path));
    (void)snprintf(
        details,
        sizeof(details),
        "{\"scan_id\":%" PRIu64 ",\"path\":\"%s\",\"module_base\":\"0x%" PRIxPTR "\",%s"
        "\"verdict\":\"signal_only\",\"first_seen_scan_id\":%" PRIu64 ","
        "\"occurrences\":%" PRIu64 ",\"suppressed_since_last_report\":%" PRIu64 "}",
        scan_id,
        escaped_path,
        baseline->base,
        extra_json != NULL ? extra_json : "",
        decision.first_scan_id,
        decision.occurrences,
        decision.suppressed_since_last_emit);

    ac_log_event(context->logger, severity, event, pid, details);
    ++stats->emitted;
}

static const char *ac_integrity_directory_state(bool present, AcPeStatus status)
{
    if (!present) {
        return "absent";
    }
    return status == AC_PE_OK ? "present" : ac_pe_status_name(status);
}

/* Reports, once per baseline, runtime directories that could not be parsed
   and control-table entries that do not point into executable code. Both
   describe the file on disk, so they are structural signals rather than
   evidence of in-memory tampering. */
static void ac_integrity_report_anomalies(
    AcContext *context,
    const AcTarget *target,
    const AcIntegrityBaseline *baseline,
    uint64_t scan_id,
    AcScanStats *stats)
{
    const AcPeRuntimeMetadata *runtime = &baseline->runtime;
    static const char *const names[3] = {
        "load_config",
        "tls_directory",
        "exception_directory"
    };
    bool present[3];
    AcPeStatus statuses[3];
    char extra[320];
    uint32_t index;

    present[0] = runtime->load_config_present;
    present[1] = runtime->tls_present;
    present[2] = runtime->exception_present;
    statuses[0] = runtime->load_config_status;
    statuses[1] = runtime->tls_status;
    statuses[2] = runtime->exception_status;

    for (index = 0; index < 3u; ++index) {
        if (!present[index] || statuses[index] == AC_PE_OK) {
            continue;
        }
        (void)snprintf(
            extra,
            sizeof(extra),
            "\"table\":\"%s\",\"status\":\"%s\","
            "\"reason\":\"runtime_directory_malformed\",",
            names[index],
            ac_pe_status_name(statuses[index]));
        ac_integrity_report_module_event(
            context,
            target->pid,
            AC_SEVERITY_MEDIUM,
            "module_control_table_anomaly",
            baseline,
            scan_id,
            extra,
            stats);
    }

    for (index = 0; index < runtime->table_count && index < AC_PE_MAX_CONTROL_TABLES; ++index) {
        const AcPeControlTable *table = &runtime->tables[index];

        if (table->invalid_entries == 0) {
            continue;
        }
        (void)snprintf(
            extra,
            sizeof(extra),
            "\"table\":\"%s\",\"table_rva\":\"0x%08x\",\"entries\":%u,"
            "\"validated_entries\":%u,\"invalid_entries\":%u,"
            "\"reason\":\"control_table_entry_outside_executable_section\",",
            ac_pe_table_name(table->kind),
            table->rva,
            table->entry_count,
            table->validated_entries,
            table->invalid_entries);
        ac_integrity_report_module_event(
            context,
            target->pid,
            AC_SEVERITY_MEDIUM,
            "module_control_table_anomaly",
            baseline,
            scan_id,
            extra,
            stats);
    }
}

static void ac_integrity_report_identity(
    AcContext *context,
    const AcTarget *target,
    AcIntegrityBaseline *baseline,
    uint64_t scan_id,
    AcScanStats *stats)
{
    char digest[AC_SHA256_HEX_SIZE];
    char extra[AC_MANIFEST_CONSTRAINT_JSON_SIZE + AC_MANIFEST_PUBLISHER_JSON_SIZE + 512];

    if (baseline->identity_reported) {
        return;
    }

    ac_sha256_to_hex(baseline->file_sha256, digest);
    (void)snprintf(
        extra,
        sizeof(extra),
        "\"file_sha256\":\"%s\",\"file_size\":%" PRIu64
        ",\"file_time\":%" PRIu64 ",\"volume_serial\":%u,"
        "\"file_index\":%" PRIu64 ",\"load_config\":\"%s\","
        "\"tls_directory\":\"%s\",\"exception_directory\":\"%s\","
        "\"control_tables\":%u,\"guard_flags\":\"0x%08x\","
        "\"dynamic_value_relocations\":%s,\"hotpatch_table\":%s,"
        "\"reason\":\"module_identity_observed\",",
        digest,
        baseline->file_size,
        baseline->file_time,
        baseline->volume_serial,
        baseline->file_index,
        ac_integrity_directory_state(
            baseline->runtime.load_config_present,
            baseline->runtime.load_config_status),
        ac_integrity_directory_state(
            baseline->runtime.tls_present,
            baseline->runtime.tls_status),
        ac_integrity_directory_state(
            baseline->runtime.exception_present,
            baseline->runtime.exception_status),
        baseline->runtime.table_count,
        baseline->runtime.guard_flags,
        baseline->runtime.dynamic_value_relocations ? "true" : "false",
        baseline->runtime.hotpatch_table ? "true" : "false");
    ac_integrity_report_module_event(
        context,
        target->pid,
        AC_SEVERITY_INFO,
        "module_identity_observed",
        baseline,
        scan_id,
        extra,
        stats);
    baseline->identity_reported = true;
    ac_integrity_report_anomalies(context, target, baseline, scan_id, stats);

    if (context->policy.manifest != NULL &&
        context->policy.manifest->trusted &&
        !baseline->manifest_reported) {
        const AcManifest *manifest = context->policy.manifest;
        AcManifestMatch match = ac_manifest_match(
            manifest,
            AC_MANIFEST_MODULE,
            target->directory,
            baseline->path,
            baseline->file_size,
            baseline->file_sha256);
        char publisher[AC_MANIFEST_PUBLISHER_JSON_SIZE];

        publisher[0] = '\0';
        if (match == AC_MANIFEST_NOT_LISTED &&
            ac_manifest_publisher_applies(manifest, AC_MANIFEST_MODULE, baseline->path)) {
            AcAuthenticodeFileKey key;
            AcAuthenticodeResult authenticode;

            /* The identity of the file the baseline hashed; the check
               opens the file again and refuses a different one. */
            key.size = baseline->file_size;
            key.write_time = baseline->file_time;
            key.file_index = baseline->file_index;
            key.volume_serial = baseline->volume_serial;
            ac_authenticode_verify(baseline->path, &key, &authenticode);
            match = ac_manifest_match_publisher(manifest, baseline->path, &authenticode);
            ac_manifest_publisher_json(&authenticode, publisher, sizeof(publisher));
        }

        if (match != AC_MANIFEST_AUTHORIZED) {
            char constraint[AC_MANIFEST_CONSTRAINT_JSON_SIZE];

            ac_manifest_constraint_json(
                ac_manifest_lookup(manifest, AC_MANIFEST_MODULE, baseline->path),
                match,
                constraint,
                sizeof(constraint));
            (void)snprintf(
                extra,
                sizeof(extra),
                "\"file_sha256\":\"%s\",\"file_size\":%" PRIu64 ",%s%s"
                "\"manifest_sha256\":\"%s\","
                "\"reason\":\"%s\",",
                digest,
                baseline->file_size,
                constraint,
                publisher,
                manifest->file_sha256,
                ac_manifest_match_reason(match, AC_MANIFEST_MODULE));
            ac_integrity_report_module_event(
                context,
                target->pid,
                ac_manifest_violation_severity(match),
                "module_manifest_violation",
                baseline,
                scan_id,
                extra,
                stats);
        }
        baseline->manifest_reported = true;
    }
}

/*
 * Compares the manifest's size= constraint with file metadata before the
 * baseline reads and hashes the file, so a replaced module is reported even
 * when it is too large or unreadable for the integrity baseline.
 */
static void ac_integrity_precheck_manifest_size(
    AcContext *context,
    const AcTarget *target,
    AcIntegrityBaseline *baseline,
    uint64_t scan_id,
    AcScanStats *stats)
{
    const AcManifest *manifest = context->policy.manifest;
    AcFileIdentity identity;
    char constraint[AC_MANIFEST_CONSTRAINT_JSON_SIZE];
    char extra[AC_MANIFEST_CONSTRAINT_JSON_SIZE + 256];

    if (manifest == NULL || !manifest->trusted || baseline->manifest_reported ||
        !ac_query_file_identity(baseline->path, &identity) ||
        ac_manifest_match_size(
            manifest,
            AC_MANIFEST_MODULE,
            baseline->path,
            identity.size) != AC_MANIFEST_SIZE_MISMATCH) {
        return;
    }
    ac_manifest_constraint_json(
        ac_manifest_lookup(manifest, AC_MANIFEST_MODULE, baseline->path),
        AC_MANIFEST_SIZE_MISMATCH,
        constraint,
        sizeof(constraint));
    (void)snprintf(
        extra,
        sizeof(extra),
        "\"file_sha256\":null,\"file_size\":%" PRIu64 ",%s"
        "\"manifest_sha256\":\"%s\",\"reason\":\"manifest_size_mismatch\",",
        identity.size,
        constraint,
        manifest->file_sha256);
    ac_integrity_report_module_event(
        context,
        target->pid,
        ac_manifest_violation_severity(AC_MANIFEST_SIZE_MISMATCH),
        "module_manifest_violation",
        baseline,
        scan_id,
        extra,
        stats);
    baseline->manifest_reported = true;
}

static bool ac_integrity_baseline_is_loaded(
    const AcIntegrityBaseline *baseline,
    const AcModuleList *modules)
{
    size_t index;

    for (index = 0; index < modules->count; ++index) {
        const AcModule *module = &modules->items[index];

        if (baseline->base == module->base &&
            _wcsicmp(baseline->path, module->path) == 0) {
            return true;
        }
    }
    return false;
}

static void ac_integrity_prune(
    AcIntegrityCache *cache,
    const AcModuleList *modules)
{
    size_t read_index;
    size_t write_index = 0;

    for (read_index = 0; read_index < cache->count; ++read_index) {
        AcIntegrityBaseline *baseline = &cache->items[read_index];

        if (!ac_integrity_baseline_is_loaded(baseline, modules)) {
            if (cache->bytes_allocated >= baseline->allocated_bytes) {
                cache->bytes_allocated -= baseline->allocated_bytes;
            } else {
                cache->bytes_allocated = 0;
            }
            ac_integrity_baseline_release(baseline);
            continue;
        }

        if (write_index != read_index) {
            cache->items[write_index] = *baseline;
            memset(baseline, 0, sizeof(*baseline));
        }
        ++write_index;
    }
    cache->count = write_index;
}

static void ac_integrity_reset_baseline(
    AcIntegrityCache *cache,
    AcIntegrityBaseline *baseline)
{
    if (cache->bytes_allocated >= baseline->allocated_bytes) {
        cache->bytes_allocated -= baseline->allocated_bytes;
    } else {
        cache->bytes_allocated = 0;
    }
    ac_integrity_baseline_release(baseline);
    ac_pe_mask_init(&baseline->mask);
    baseline->unavailable = false;
    baseline->unavailable_reason = NULL;
    baseline->unavailable_since_scan_id = 0;
    baseline->identity_reported = false;
    baseline->manifest_reported = false;
}

static bool ac_integrity_file_identity_matches(
    const AcIntegrityBaseline *baseline)
{
    AcFileIdentity identity;

    if (!ac_query_file_identity(baseline->path, &identity)) {
        return false;
    }
    return identity.size == baseline->file_size &&
           identity.write_time == baseline->file_time &&
           identity.file_index == baseline->file_index &&
           identity.volume_serial == baseline->volume_serial;
}

typedef enum AcIntegrityBlockVerdict {
    AC_INTEGRITY_BLOCK_MODIFIED = 0,
    AC_INTEGRITY_BLOCK_HOTPATCH
} AcIntegrityBlockVerdict;

/* Re-derives the expected bytes of a whole compared range from the file, with
   the baseline mask applied, so the exact modified RVA, the surrounding bytes
   and a possible hot patch can be reported. Only runs when a block already
   mismatched. The caller frees *expected_out. */
static bool ac_integrity_expected_range(
    AcContext *context,
    const AcIntegrityBaseline *baseline,
    const AcIntegritySection *section,
    const AcModule *module,
    uint8_t **expected_out)
{
    uint8_t *file_data = NULL;
    size_t file_size = 0;
    AcFileIdentity identity;
    uint8_t digest[AC_SHA256_DIGEST_SIZE];
    AcPeImage image;
    AcPeMask scratch_mask;
    uint8_t *materialized;
    bool ok = false;

    *expected_out = NULL;
    if (!ac_read_file_bounded(
            module->path,
            context->policy.integrity_max_file_bytes,
            &file_data,
            &file_size,
            &identity,
            digest)) {
        return false;
    }
    /* A different file cannot explain the bytes the baseline was built from. */
    if (memcmp(digest, baseline->file_sha256, sizeof(digest)) != 0 ||
        ac_pe_parse(file_data, file_size, &image) != AC_PE_OK) {
        free(file_data);
        return false;
    }

    materialized = (uint8_t *)malloc(section->size);
    if (materialized == NULL) {
        free(file_data);
        return false;
    }

    ac_pe_mask_init(&scratch_mask);
    if (ac_pe_materialize_range(
            &image,
            section->rva,
            section->size,
            (int64_t)((uint64_t)module->base - image.image_base),
            materialized,
            &scratch_mask) == AC_PE_OK) {
        ac_pe_mask_zero(&baseline->mask, materialized, section->rva, section->size);
        ok = true;
    }
    ac_pe_mask_free(&scratch_mask);
    free(file_data);

    if (!ok) {
        free(materialized);
        return false;
    }
    *expected_out = materialized;
    return true;
}

static void ac_integrity_module_path_at(
    const AcContext *context,
    uint64_t address,
    char *escaped,
    size_t escaped_size)
{
    char path_utf8[MAX_PATH * 3];
    size_t index;

    (void)strcpy_s(escaped, escaped_size, "");
    for (index = 0; index < context->modules.count; ++index) {
        const AcModule *candidate = &context->modules.items[index];

        if (address >= (uint64_t)candidate->base &&
            address - (uint64_t)candidate->base < (uint64_t)candidate->size) {
            if (ac_wide_to_utf8(candidate->path, path_utf8, sizeof(path_utf8))) {
                (void)ac_json_escape(path_utf8, escaped, escaped_size);
            }
            return;
        }
    }
}

/* Applies the hot-patch contract (see ac_pe_match_hotpatch) around the first
   differing byte of a block. The window reaches 6 bytes before and 7 bytes
   after that byte, so a patch split across two 4 KiB blocks is recognised
   from either side; every other difference in the block must fall inside
   it. */
static bool ac_integrity_match_hotpatch(
    AcContext *context,
    const AcTarget *target,
    const AcIntegrityBaseline *baseline,
    const AcIntegritySection *section,
    const uint8_t *expected_range,
    uint32_t first_difference,
    uint32_t last_difference,
    AcScanStats *stats,
    AcPeHotpatch *patch_out)
{
    uint8_t observed[AC_PE_HOTPATCH_WINDOW * 2u];
    const uint32_t window_start = first_difference > AC_PE_HOTPATCH_WINDOW - 1u
        ? first_difference - (AC_PE_HOTPATCH_WINDOW - 1u)
        : 0;
    const uint32_t window_end = section->size - first_difference > AC_PE_HOTPATCH_WINDOW
        ? first_difference + AC_PE_HOTPATCH_WINDOW
        : section->size;
    const uint32_t length = window_end - window_start;
    SIZE_T read_bytes = 0;

    if (section->table != AC_PE_TABLE_NONE ||
        last_difference >= window_end ||
        length > sizeof(observed) ||
        stats->integrity_bytes >= context->policy.integrity_budget_bytes) {
        return false;
    }
    if (!ReadProcessMemory(
            target->process,
            (LPCVOID)(baseline->base + section->rva + window_start),
            observed,
            length,
            &read_bytes) ||
        read_bytes != (SIZE_T)length) {
        return false;
    }
    stats->integrity_bytes += length;
    ac_pe_mask_zero(&baseline->mask, observed, section->rva + window_start, length);
    return ac_pe_match_hotpatch(
        expected_range + window_start,
        observed,
        length,
        section->rva + window_start,
        patch_out);
}

static AcIntegrityBlockVerdict ac_integrity_report_section_block(
    AcContext *context,
    const AcTarget *target,
    const AcIntegrityBaseline *baseline,
    const AcIntegritySection *section,
    const AcModule *module,
    uint32_t block_offset,
    uint32_t block_length,
    const uint8_t *observed,
    const uint8_t *expected_hash,
    const uint8_t *observed_hash,
    uint64_t scan_id,
    AcScanStats *stats)
{
    char expected_hash_hex[AC_SHA256_HEX_SIZE];
    char observed_hash_hex[AC_SHA256_HEX_SIZE];
    char expected_bytes[AC_INTEGRITY_HEX_PREVIEW * 2u + 1u];
    char observed_bytes[AC_INTEGRITY_HEX_PREVIEW * 2u + 1u];
    char extra[MAX_PATH * 6 + 1024];
    char location[160];
    char pattern[96];
    /* Section names are raw header bytes chosen by the module author. */
    char section_name[(AC_PE_SECTION_NAME_SIZE - 1u) * 6u + 1u];
    uint8_t *expected_range = NULL;
    uint32_t diff_offset = 0;
    uint32_t last_offset = 0;
    uint32_t preview;
    bool located = false;
    AcPeHotpatch patch;

    ac_sha256_to_hex(expected_hash, expected_hash_hex);
    ac_sha256_to_hex(observed_hash, observed_hash_hex);
    (void)ac_json_escape(section->name, section_name, sizeof(section_name));
    (void)strcpy_s(pattern, sizeof(pattern), "\"pattern\":\"unclassified\",");

    if (ac_integrity_expected_range(context, baseline, section, module, &expected_range)) {
        located = ac_pe_find_difference(
            expected_range + block_offset,
            observed,
            block_length,
            &diff_offset,
            &last_offset);
    }

    if (located &&
        ac_integrity_match_hotpatch(
            context,
            target,
            baseline,
            section,
            expected_range,
            block_offset + diff_offset,
            block_offset + last_offset,
            stats,
            &patch)) {
        const uint64_t jump_target =
            ac_pe_hotpatch_target(&patch, (uint64_t)baseline->base, baseline->is_64bit);

        if (ac_range_index_contains(&context->module_ranges, (uintptr_t)jump_target, 1u)) {
            char target_module[MAX_PATH * 6];

            ac_integrity_module_path_at(context, jump_target, target_module, sizeof(target_module));
            (void)snprintf(
                extra,
                sizeof(extra),
                "\"section\":\"%s\",\"entry_rva\":\"0x%08x\","
                "\"padding_rva\":\"0x%08x\",\"padding_byte\":\"0x%02x\","
                "\"target\":\"0x%" PRIx64 "\",\"target_module\":\"%s\","
                "\"reason\":\"hotpatch_into_loaded_module\",",
                section_name,
                patch.entry_rva,
                patch.padding_rva,
                patch.padding_byte,
                jump_target,
                target_module);
            ac_integrity_report_module_event(
                context,
                target->pid,
                AC_SEVERITY_LOW,
                "module_hotpatch_observed",
                baseline,
                scan_id,
                extra,
                stats);
            free(expected_range);
            return AC_INTEGRITY_BLOCK_HOTPATCH;
        }
        (void)snprintf(
            pattern,
            sizeof(pattern),
            "\"pattern\":\"hotpatch_outside_loaded_modules\","
            "\"hotpatch_target\":\"0x%" PRIx64 "\",",
            jump_target);
    }

    preview = block_length - diff_offset < AC_INTEGRITY_HEX_PREVIEW
        ? block_length - diff_offset
        : AC_INTEGRITY_HEX_PREVIEW;
    if (located) {
        ac_bytes_to_hex(expected_range + block_offset + diff_offset, preview, expected_bytes);
        ac_bytes_to_hex(observed + diff_offset, preview, observed_bytes);
        (void)snprintf(
            location,
            sizeof(location),
            "\"modified_rva\":\"0x%08x\",",
            section->rva + block_offset + diff_offset);
    } else {
        (void)strcpy_s(expected_bytes, sizeof(expected_bytes), "");
        (void)strcpy_s(observed_bytes, sizeof(observed_bytes), "");
        (void)strcpy_s(location, sizeof(location), "\"modified_rva\":null,");
    }
    free(expected_range);

    if (section->table != AC_PE_TABLE_NONE) {
        char entry_index[32];

        if (located && section->entry_size != 0) {
            (void)snprintf(
                entry_index,
                sizeof(entry_index),
                "%u",
                (block_offset + diff_offset) / section->entry_size);
        } else {
            (void)strcpy_s(entry_index, sizeof(entry_index), "null");
        }
        (void)snprintf(
            extra,
            sizeof(extra),
            "\"section\":\"%s\",\"table\":\"%s\",\"table_rva\":\"0x%08x\","
            "\"table_size\":%u,\"entry_index\":%s,"
            "\"block_rva\":\"0x%08x\",\"block_size\":%u,%s"
            "\"expected_sha256\":\"%s\",\"observed_sha256\":\"%s\","
            "\"expected_bytes\":\"%s\",\"observed_bytes\":\"%s\","
            "\"reason\":\"control_table_modified\",",
            section_name,
            ac_pe_table_name(section->table),
            section->rva,
            section->size,
            entry_index,
            section->rva + block_offset,
            block_length,
            location,
            expected_hash_hex,
            observed_hash_hex,
            expected_bytes,
            observed_bytes);
        ac_integrity_report_module_event(
            context,
            target->pid,
            AC_SEVERITY_HIGH,
            "module_control_table_modified",
            baseline,
            scan_id,
            extra,
            stats);
        return AC_INTEGRITY_BLOCK_MODIFIED;
    }

    (void)snprintf(
        extra,
        sizeof(extra),
        "\"section\":\"%s\",\"block_rva\":\"0x%08x\",\"block_size\":%u,"
        "%s\"expected_sha256\":\"%s\",\"observed_sha256\":\"%s\","
        "%s%s%s%s%s%s"
        "\"reason\":\"executable_section_modified\",",
        section_name,
        section->rva + block_offset,
        block_length,
        location,
        expected_hash_hex,
        observed_hash_hex,
        located ? "\"expected_bytes\":\"" : "",
        located ? expected_bytes : "",
        located ? "\",\"observed_bytes\":\"" : "",
        located ? observed_bytes : "",
        located ? "\"," : "",
        pattern);

    ac_integrity_report_module_event(
        context,
        target->pid,
        AC_SEVERITY_HIGH,
        "module_section_modified",
        baseline,
        scan_id,
        extra,
        stats);
    return AC_INTEGRITY_BLOCK_MODIFIED;
}

static bool ac_integrity_compare_sections(
    AcContext *context,
    const AcTarget *target,
    AcIntegrityBaseline *baseline,
    const AcModule *module,
    uint64_t scan_id,
    AcScanStats *stats)
{
    size_t section_index;

    for (section_index = 0; section_index < baseline->section_count; ++section_index) {
        const AcIntegritySection *section = &baseline->sections[section_index];
        uint32_t block;

        for (block = 0; block < section->block_count; ++block) {
            const uint32_t offset = block * AC_INTEGRITY_BLOCK_SIZE;
            const uint32_t length = section->size - offset < AC_INTEGRITY_BLOCK_SIZE
                ? section->size - offset
                : AC_INTEGRITY_BLOCK_SIZE;
            const uint8_t *expected_hash =
                section->block_hashes + (size_t)block * AC_SHA256_DIGEST_SIZE;
            uint8_t observed_hash[AC_SHA256_DIGEST_SIZE];
            SIZE_T read_bytes = 0;

            if (stats->integrity_bytes >= context->policy.integrity_budget_bytes) {
                return false;
            }

            if (!ReadProcessMemory(
                    target->process,
                    (LPCVOID)(baseline->base + section->rva + offset),
                    context->integrity_block,
                    length,
                    &read_bytes) ||
                read_bytes != (SIZE_T)length) {
                ++stats->integrity_unreadable_blocks;
                continue;
            }

            stats->integrity_bytes += length;
            ++stats->integrity_blocks_checked;

            ac_pe_mask_zero(
                &baseline->mask,
                context->integrity_block,
                section->rva + offset,
                length);
            ac_sha256(context->integrity_block, length, observed_hash);

            if (memcmp(observed_hash, expected_hash, AC_SHA256_DIGEST_SIZE) == 0) {
                continue;
            }

            if (ac_integrity_report_section_block(
                    context,
                    target,
                    baseline,
                    section,
                    module,
                    offset,
                    length,
                    context->integrity_block,
                    expected_hash,
                    observed_hash,
                    scan_id,
                    stats) == AC_INTEGRITY_BLOCK_HOTPATCH) {
                ++stats->integrity_hotpatches;
            } else {
                ++stats->integrity_blocks_modified;
            }
        }
    }

    return true;
}

/* Loader-written function pointers (CFG check and dispatch, XFG, guarded
   memcpy, RF routines) are excluded from byte comparison. Each must still
   hold either its relocated on-disk value (never written) or an address
   inside a loader-visible module; anything else disables or redirects the
   guard. */
static bool ac_integrity_check_guard_slots(
    AcContext *context,
    const AcTarget *target,
    const AcIntegrityBaseline *baseline,
    uint64_t scan_id,
    AcScanStats *stats)
{
    size_t reported = 0;
    uint32_t index;

    for (index = 0;
         index < baseline->runtime.slot_count && index < AC_PE_MAX_LOADER_SLOTS;
         ++index) {
        const AcPeLoaderSlot *slot = &baseline->runtime.slots[index];
        uint64_t pointer = 0;
        SIZE_T read_bytes = 0;
        char extra[320];

        if (!slot->function_pointer || slot->width > sizeof(pointer)) {
            continue;
        }
        if (stats->integrity_bytes >= context->policy.integrity_budget_bytes ||
            reported >= AC_INTEGRITY_MAX_HOOK_EVENTS) {
            return stats->integrity_bytes < context->policy.integrity_budget_bytes;
        }
        if (!ReadProcessMemory(
                target->process,
                (LPCVOID)(baseline->base + slot->rva),
                &pointer,
                slot->width,
                &read_bytes) ||
            read_bytes != (SIZE_T)slot->width) {
            continue;
        }
        stats->integrity_bytes += slot->width;
        ++stats->integrity_guard_slots_checked;

        if (pointer == baseline->slot_expected[index] ||
            (pointer != 0 &&
             ac_range_index_contains(&context->module_ranges, (uintptr_t)pointer, 1u))) {
            continue;
        }

        ++stats->integrity_guard_hooks;
        ++reported;
        (void)snprintf(
            extra,
            sizeof(extra),
            "\"slot\":\"%s\",\"slot_rva\":\"0x%08x\",\"target\":\"0x%" PRIx64 "\","
            "\"expected\":\"0x%" PRIx64 "\","
            "\"reason\":\"guard_pointer_outside_loaded_modules\",",
            ac_pe_slot_name(slot->kind),
            slot->rva,
            pointer,
            baseline->slot_expected[index]);
        ac_integrity_report_module_event(
            context,
            target->pid,
            AC_SEVERITY_HIGH,
            "guard_function_pointer_hook",
            baseline,
            scan_id,
            extra,
            stats);
    }
    return true;
}

/* Walks the import thunk RVAs captured when the baseline was built, so a
   steady-state scan touches process memory only. */
static bool ac_integrity_check_imports(
    AcContext *context,
    const AcTarget *target,
    const AcIntegrityBaseline *baseline,
    uint64_t scan_id,
    AcScanStats *stats)
{
    /* Slot width follows the module, not the collector: a 64-bit collector
       inspecting a WOW64 module must read 4-byte thunks. */
    const SIZE_T slot_size = baseline->is_64bit ? 8u : 4u;
    size_t reported = 0;
    uint32_t index;

    if (baseline->iat_slot_rvas == NULL || baseline->iat_slot_count == 0) {
        return true;
    }

    for (index = 0; index < baseline->iat_slot_count; ++index) {
        const uint32_t slot_rva = baseline->iat_slot_rvas[index];
        uint64_t pointer = 0;
        SIZE_T read_bytes = 0;

        if (stats->integrity_bytes >= context->policy.integrity_budget_bytes ||
            reported >= AC_INTEGRITY_MAX_HOOK_EVENTS) {
            return stats->integrity_bytes < context->policy.integrity_budget_bytes;
        }

        if (!ReadProcessMemory(
                target->process,
                (LPCVOID)(baseline->base + slot_rva),
                &pointer,
                slot_size,
                &read_bytes) ||
            read_bytes != slot_size) {
            continue;
        }

        stats->integrity_bytes += (uint64_t)slot_size;
        ++stats->integrity_iat_slots_checked;

        if (pointer == 0 ||
            ac_range_index_contains(
                &context->module_ranges,
                (uintptr_t)pointer,
                1u)) {
            continue;
        }

        {
            char extra[320];

            ++stats->integrity_iat_hooks;
            ++reported;
            (void)snprintf(
                extra,
                sizeof(extra),
                "\"slot_rva\":\"0x%08x\",\"target\":\"0x%" PRIx64 "\","
                "\"delay_load\":%s,"
                "\"reason\":\"iat_entry_outside_loaded_modules\",",
                slot_rva,
                pointer,
                baseline->iat_delay_load != NULL &&
                        baseline->iat_delay_load[index] != 0
                    ? "true"
                    : "false");
            ac_integrity_report_module_event(
                context,
                target->pid,
                AC_SEVERITY_HIGH,
                "import_table_hook",
                baseline,
                scan_id,
                extra,
                stats);
        }
    }
    return true;
}

static bool ac_integrity_check_exports(
    AcContext *context,
    const AcTarget *target,
    const AcIntegrityBaseline *baseline,
    uint64_t scan_id,
    AcScanStats *stats)
{
    uint32_t index;
    size_t reported = 0;

    if (baseline->export_rvas == NULL || baseline->export_count == 0) {
        return true;
    }

    for (index = 0; index < baseline->export_count; ++index) {
        uint32_t observed = 0;
        SIZE_T read_bytes = 0;

        if (stats->integrity_bytes >= context->policy.integrity_budget_bytes ||
            reported >= AC_INTEGRITY_MAX_HOOK_EVENTS) {
            return stats->integrity_bytes < context->policy.integrity_budget_bytes;
        }

        if (!ReadProcessMemory(
                target->process,
                (LPCVOID)(baseline->base + baseline->export_table_rva + index * 4u),
                &observed,
                sizeof(observed),
                &read_bytes) ||
            read_bytes != sizeof(observed)) {
            continue;
        }

        stats->integrity_bytes += sizeof(observed);
        ++stats->integrity_export_slots_checked;

        if (observed == baseline->export_rvas[index] &&
            (observed == 0 || observed < baseline->size_of_image)) {
            continue;
        }

        {
            char extra[320];

            ++stats->integrity_export_hooks;
            ++reported;
            (void)snprintf(
                extra,
                sizeof(extra),
                "\"export_index\":%u,\"expected_rva\":\"0x%08x\","
                "\"observed_rva\":\"0x%08x\",\"outside_image\":%s,"
                "\"reason\":\"export_entry_modified\",",
                index,
                baseline->export_rvas[index],
                observed,
                observed >= baseline->size_of_image ? "true" : "false");
            ac_integrity_report_module_event(
                context,
                target->pid,
                AC_SEVERITY_HIGH,
                "export_table_hook",
                baseline,
                scan_id,
                extra,
                stats);
        }
    }
    return true;
}

void ac_verify_module_integrity(
    AcContext *context,
    const AcTarget *target,
    uint64_t scan_id,
    AcScanStats *stats)
{
    size_t visited;
    size_t module_count;

    if (context == NULL || target == NULL || stats == NULL ||
        !context->policy.verify_module_integrity) {
        return;
    }

    ac_integrity_prune(&context->integrity, &context->modules);
    module_count = context->modules.count;
    if (module_count == 0) {
        return;
    }
    if (context->scans_completed == 0) {
        uint64_t random_start = 0;

        if (BCryptGenRandom(
                NULL,
                (PUCHAR)&random_start,
                (ULONG)sizeof(random_start),
                BCRYPT_USE_SYSTEM_PREFERRED_RNG) >= 0) {
            context->integrity_cursor = (size_t)(random_start % module_count);
        }
    }

    for (visited = 0; visited < module_count; ++visited) {
        const size_t module_index =
            (context->integrity_cursor + visited) % module_count;
        const AcModule *module = &context->modules.items[module_index];
        AcIntegrityBaseline *baseline;
        char path_utf8[MAX_PATH * 3];
        uint64_t path_hash;
        bool complete;

        if (stats->integrity_bytes >= context->policy.integrity_budget_bytes) {
            stats->integrity_modules_skipped += module_count - visited;
            break;
        }
        if (module->path[0] == L'\0') {
            ++stats->integrity_modules_skipped;
            continue;
        }

        if (!ac_wide_to_utf8(module->path, path_utf8, sizeof(path_utf8))) {
            ++stats->integrity_modules_skipped;
            continue;
        }
        path_hash = ac_fnv1a64_text_ci(AC_FNV1A64_OFFSET, path_utf8);

        baseline = ac_integrity_lookup(&context->integrity, module, path_hash);
        if (baseline == NULL) {
            if (context->integrity.bytes_allocated >=
                context->policy.integrity_baseline_budget_bytes) {
                ++stats->integrity_modules_skipped;
                continue;
            }
            baseline = ac_integrity_allocate(&context->integrity, module, path_hash);
            if (baseline == NULL) {
                ++stats->integrity_modules_skipped;
                continue;
            }
        }

        if (baseline->unavailable) {
            if (baseline->unavailable_since_scan_id != 0 &&
                scan_id - baseline->unavailable_since_scan_id <
                    AC_INTEGRITY_UNAVAILABLE_RETRY_SCANS) {
                ++stats->integrity_modules_skipped;
                continue;
            }
            ac_integrity_reset_baseline(&context->integrity, baseline);
        }

        if (baseline->ready &&
            !ac_integrity_file_identity_matches(baseline)) {
            char extra[192];

            ++stats->integrity_file_changes;
            (void)snprintf(
                extra,
                sizeof(extra),
                "\"previous_file_time\":%" PRIu64
                ",\"previous_file_index\":%" PRIu64
                ",\"reason\":\"module_file_identity_changed\",",
                baseline->file_time,
                baseline->file_index);
            ac_integrity_report_module_event(
                context,
                target->pid,
                AC_SEVERITY_HIGH,
                "module_file_identity_changed",
                baseline,
                scan_id,
                extra,
                stats);
            ac_integrity_reset_baseline(&context->integrity, baseline);
        }

        if (!baseline->ready) {
            ac_integrity_precheck_manifest_size(
                context,
                target,
                baseline,
                scan_id,
                stats);
            if (!ac_integrity_build_baseline(context, baseline, module)) {
                char extra[256];

                ++stats->integrity_modules_unavailable;
                baseline->unavailable_since_scan_id = scan_id;
                (void)snprintf(
                    extra,
                    sizeof(extra),
                    "\"reason\":\"%s\",",
                    baseline->unavailable_reason != NULL
                        ? baseline->unavailable_reason
                        : "unknown");
                ac_integrity_report_module_event(
                    context,
                    target->pid,
                    AC_SEVERITY_LOW,
                    "module_integrity_unavailable",
                    baseline,
                    scan_id,
                    extra,
                    stats);
                continue;
            }
        }

        ac_integrity_report_identity(context, target, baseline, scan_id, stats);
        complete = ac_integrity_compare_sections(
            context,
            target,
            baseline,
            module,
            scan_id,
            stats);
        if (complete) {
            complete = ac_integrity_check_exports(
                context,
                target,
                baseline,
                scan_id,
                stats);
        }
        if (complete) {
            complete = ac_integrity_check_imports(
                context,
                target,
                baseline,
                scan_id,
                stats);
        }
        if (complete) {
            complete = ac_integrity_check_guard_slots(
                context,
                target,
                baseline,
                scan_id,
                stats);
        }
        if (complete) {
            ++stats->integrity_modules_checked;
        } else {
            ++stats->integrity_modules_partial;
        }
    }

    context->integrity_cursor =
        (context->integrity_cursor + (visited == 0 ? 1u : visited)) % module_count;
}
