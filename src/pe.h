#ifndef AC_PE_H
#define AC_PE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define AC_PE_MAX_SECTIONS 96u
#define AC_PE_DIRECTORY_COUNT 16u
#define AC_PE_SECTION_NAME_SIZE 9u

#define AC_PE_DIRECTORY_EXPORT 0u
#define AC_PE_DIRECTORY_IMPORT 1u
#define AC_PE_DIRECTORY_EXCEPTION 3u
#define AC_PE_DIRECTORY_BASERELOC 5u
#define AC_PE_DIRECTORY_TLS 9u
#define AC_PE_DIRECTORY_LOAD_CONFIG 10u
#define AC_PE_DIRECTORY_IAT 12u
#define AC_PE_DIRECTORY_DELAY_IMPORT 13u

#define AC_PE_SCN_CNT_CODE 0x00000020u
#define AC_PE_SCN_MEM_EXECUTE 0x20000000u
#define AC_PE_SCN_MEM_WRITE 0x80000000u

#define AC_PE_MACHINE_I386 0x014cu
#define AC_PE_MACHINE_AMD64 0x8664u
#define AC_PE_MACHINE_ARM64 0xaa64u

/* Upper bounds on runtime metadata, so hostile headers cannot make the
   parser do unbounded work. */
#define AC_PE_MAX_CONTROL_TABLES 8u
#define AC_PE_MAX_LOADER_SLOTS 12u
#define AC_PE_MAX_TLS_CALLBACKS 256u
#define AC_PE_MAX_VALIDATED_ENTRIES (1u << 20)

/* Classic hot-patch layout: a 5-byte padding area before a function entry
   whose first instruction is at least 2 bytes long. */
#define AC_PE_HOTPATCH_PADDING 5u
#define AC_PE_HOTPATCH_ENTRY 2u
#define AC_PE_HOTPATCH_WINDOW (AC_PE_HOTPATCH_PADDING + AC_PE_HOTPATCH_ENTRY)

typedef enum AcPeStatus {
    AC_PE_OK = 0,
    AC_PE_ERR_TRUNCATED,
    AC_PE_ERR_NOT_PE,
    AC_PE_ERR_UNSUPPORTED,
    AC_PE_ERR_MALFORMED,
    AC_PE_ERR_NO_MEMORY
} AcPeStatus;

typedef struct AcPeSection {
    char name[AC_PE_SECTION_NAME_SIZE];
    uint32_t virtual_address;
    uint32_t virtual_size;
    uint32_t raw_offset;
    uint32_t raw_size;
    uint32_t characteristics;
} AcPeSection;

typedef struct AcPeDirectory {
    uint32_t rva;
    uint32_t size;
} AcPeDirectory;

typedef struct AcPeImage {
    const uint8_t *data;
    size_t size;
    bool is_64bit;
    uint16_t machine;
    uint16_t section_count;
    uint32_t size_of_image;
    uint32_t size_of_headers;
    uint32_t entry_point;
    uint64_t image_base;
    AcPeSection sections[AC_PE_MAX_SECTIONS];
    AcPeDirectory directories[AC_PE_DIRECTORY_COUNT];
} AcPeImage;

typedef struct AcPeRange {
    uint32_t start;
    uint32_t end;
} AcPeRange;

/* Sorted, merged set of RVA ranges excluded from integrity comparison. */
typedef struct AcPeMask {
    AcPeRange *items;
    size_t count;
    size_t capacity;
    bool finalized;
} AcPeMask;

const char *ac_pe_status_name(AcPeStatus status);

AcPeStatus ac_pe_parse(const uint8_t *data, size_t size, AcPeImage *image);
bool ac_pe_section_is_executable(const AcPeSection *section);
const AcPeSection *ac_pe_find_section_by_rva(const AcPeImage *image, uint32_t rva);
bool ac_pe_rva_to_offset(const AcPeImage *image, uint32_t rva, uint32_t *offset_out);
bool ac_pe_read_u32_rva(const AcPeImage *image, uint32_t rva, uint32_t *value_out);

void ac_pe_mask_init(AcPeMask *mask);
void ac_pe_mask_free(AcPeMask *mask);
void ac_pe_mask_clear(AcPeMask *mask);
bool ac_pe_mask_add(AcPeMask *mask, uint32_t rva, uint32_t size);
void ac_pe_mask_finalize(AcPeMask *mask);
bool ac_pe_mask_covers(const AcPeMask *mask, uint32_t rva);
void ac_pe_mask_zero(
    const AcPeMask *mask,
    uint8_t *buffer,
    uint32_t buffer_rva,
    uint32_t buffer_size);

/* Reconstruct the bytes the loader is expected to place at a section's RVA. */
AcPeStatus ac_pe_materialize_section(
    const AcPeImage *image,
    const AcPeSection *section,
    uint8_t *output,
    uint32_t output_size);

/* Rebase a materialized section. Relocation forms this build cannot apply are
   added to `mask` so they are excluded from comparison instead of misreported. */
AcPeStatus ac_pe_apply_relocations(
    const AcPeImage *image,
    const AcPeSection *section,
    uint8_t *buffer,
    int64_t delta,
    AcPeMask *mask);

/* Exclude loader-populated import address tables from comparison. */
AcPeStatus ac_pe_mask_import_tables(const AcPeImage *image, AcPeMask *mask);

typedef bool (*AcPeIatVisitor)(void *user, uint32_t slot_rva, bool delay_load);
AcPeStatus ac_pe_for_each_iat_slot(
    const AcPeImage *image,
    AcPeIatVisitor visitor,
    void *user);

AcPeStatus ac_pe_export_functions(
    const AcPeImage *image,
    uint32_t *table_rva_out,
    uint32_t *count_out);

/* Read-only tables the loader and the runtime consult for control flow. In
   memory they must equal the file after base relocations. */
typedef enum AcPeTableKind {
    AC_PE_TABLE_NONE = 0,
    AC_PE_TABLE_EXCEPTION,
    AC_PE_TABLE_SAFESEH,
    AC_PE_TABLE_CFG_FUNCTIONS,
    AC_PE_TABLE_CFG_IAT_ENTRIES,
    AC_PE_TABLE_CFG_LONGJUMP,
    AC_PE_TABLE_EH_CONTINUATION,
    AC_PE_TABLE_TLS_CALLBACKS
} AcPeTableKind;

typedef struct AcPeControlTable {
    AcPeTableKind kind;
    uint32_t rva;
    uint32_t size;
    uint32_t entry_size;
    uint32_t entry_count;
    /* Entries checked against the section table (at most
       AC_PE_MAX_VALIDATED_ENTRIES), and how many of those do not point into
       an executable section of this image. */
    uint32_t validated_entries;
    uint32_t invalid_entries;
} AcPeControlTable;

/* Pointer-sized or smaller slots the loader writes after mapping. They are
   excluded from byte comparison; function-pointer slots are validated by
   target instead. */
typedef enum AcPeSlotKind {
    AC_PE_SLOT_NONE = 0,
    AC_PE_SLOT_SECURITY_COOKIE,
    AC_PE_SLOT_TLS_INDEX,
    AC_PE_SLOT_GUARD_CHECK,
    AC_PE_SLOT_GUARD_DISPATCH,
    AC_PE_SLOT_XFG_CHECK,
    AC_PE_SLOT_XFG_DISPATCH,
    AC_PE_SLOT_XFG_TABLE_DISPATCH,
    AC_PE_SLOT_GUARD_MEMCPY,
    AC_PE_SLOT_RF_FAILURE,
    AC_PE_SLOT_RF_VERIFY_STACK
} AcPeSlotKind;

typedef struct AcPeLoaderSlot {
    AcPeSlotKind kind;
    uint32_t rva;
    uint32_t width;
    bool function_pointer;
} AcPeLoaderSlot;

typedef struct AcPeRuntimeMetadata {
    /* AC_PE_OK when the directory is absent or well formed. A malformed
       directory contributes no tables or slots. */
    AcPeStatus load_config_status;
    AcPeStatus tls_status;
    AcPeStatus exception_status;
    bool load_config_present;
    bool tls_present;
    bool exception_present;
    uint32_t load_config_size;
    uint32_t guard_flags;
    /* Loader transformations this build does not normalise. */
    bool dynamic_value_relocations;
    bool hotpatch_table;
    AcPeControlTable tables[AC_PE_MAX_CONTROL_TABLES];
    uint32_t table_count;
    AcPeLoaderSlot slots[AC_PE_MAX_LOADER_SLOTS];
    uint32_t slot_count;
} AcPeRuntimeMetadata;

/* Parses the load configuration, TLS and exception directories. Returns
   AC_PE_ERR_MALFORMED only for NULL arguments; per-directory problems are
   reported in the *_status fields. */
AcPeStatus ac_pe_parse_runtime_metadata(
    const AcPeImage *image,
    AcPeRuntimeMetadata *metadata);

const char *ac_pe_table_name(AcPeTableKind kind);
const char *ac_pe_slot_name(AcPeSlotKind kind);

/* Excludes every loader-written slot from comparison. */
AcPeStatus ac_pe_mask_loader_slots(
    const AcPeRuntimeMetadata *metadata,
    AcPeMask *mask);

/* Reconstructs the bytes the loader is expected to place at an arbitrary RVA
   range (which may span headers and several sections), with base relocations
   for `delta` applied. Bytes without file backing are zero in `output` and
   added to `mask`. */
AcPeStatus ac_pe_materialize_range(
    const AcPeImage *image,
    uint32_t rva,
    uint32_t size,
    int64_t delta,
    uint8_t *output,
    AcPeMask *mask);

/* Finds the first and last index at which two equally long buffers differ. */
bool ac_pe_find_difference(
    const uint8_t *expected,
    const uint8_t *observed,
    uint32_t length,
    uint32_t *first_out,
    uint32_t *last_out);

/* Supported hot-patch contract. A difference is a hot patch when, inside the
   window, every differing byte lies in [entry - 5, entry + 2) and:
     - the file has 5 identical padding bytes (0xCC or 0x90) before entry;
     - memory has `E9 rel32` (jmp) in that padding;
     - memory has `EB F9` (jmp $-5) at entry;
     - the file's entry bytes are not already `EB F9`.
   Anything else, including a padding jump without the entry switch, is not a
   hot patch. The jump target is reported, not trusted: the caller decides
   whether it lies inside a loader-visible image. */
typedef struct AcPeHotpatch {
    uint32_t entry_rva;
    uint32_t padding_rva;
    int32_t displacement;
    uint8_t padding_byte;
} AcPeHotpatch;

bool ac_pe_match_hotpatch(
    const uint8_t *expected,
    const uint8_t *observed,
    uint32_t length,
    uint32_t window_rva,
    AcPeHotpatch *patch_out);

uint64_t ac_pe_hotpatch_target(
    const AcPeHotpatch *patch,
    uint64_t module_base,
    bool is_64bit);

#endif
