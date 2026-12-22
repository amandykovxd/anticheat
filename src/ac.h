#ifndef AC_H
#define AC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <windows.h>

#include "ac_driver_protocol.h"
#include "attestation_response.h"
#include "dedup.h"
#include "manifest.h"
#include "pe.h"
#include "ranges.h"
#include "sha256.h"
#include "text.h"

#define AC_AGENT_NAME "anticheat-collector"
#define AC_AGENT_VERSION "0.6.0"
#define AC_SCHEMA_VERSION 5u

#define AC_MAX_MODULES 8192u
#define AC_MAX_SNAPSHOT_RETRIES 16u
#define AC_MAX_ALLOW_ROOTS 24u
#define AC_PROBE_BYTES 4096u
#define AC_DEDUP_CAPACITY 4096u

#define AC_INTEGRITY_BLOCK_SIZE 4096u
#define AC_INTEGRITY_MAX_BASELINES 1024u
#define AC_INTEGRITY_MAX_EXPORTS 65536u
#define AC_INTEGRITY_MAX_IAT_SLOTS 65536u
#define AC_INTEGRITY_MAX_HOOK_EVENTS 16u
#define AC_KERNEL_MAX_IMAGE_OBSERVATIONS 256u
#define AC_KERNEL_MAX_THREAD_OBSERVATIONS 256u
#define AC_KERNEL_MAX_MISMATCH_EVENTS 32u
/*
 * Largest distance between the driver's thread-creation timestamp and the
 * creation time of the thread the ID resolves to (one second, in 100 ns
 * units). Both are read from the system clock during thread creation; the
 * callback timestamp can lag by one clock tick.
 */
#define AC_KERNEL_THREAD_CREATE_TOLERANCE_100NS UINT64_C(10000000)
#define AC_THREAT_DEDUP_CAPACITY 256u
#define AC_MAX_DISPATCH_WATCHES 64u
#define AC_MAX_VTABLE_ENTRIES 64u
#define AC_ATTESTATION_CHALLENGE_BYTES 16u
#define AC_ATTESTATION_CHALLENGE_HEX_SIZE \
    (AC_ATTESTATION_CHALLENGE_BYTES * 2u + 1u)

typedef enum AcSeverity {
    AC_SEVERITY_INFO,
    AC_SEVERITY_LOW,
    AC_SEVERITY_MEDIUM,
    AC_SEVERITY_HIGH
} AcSeverity;

typedef struct AcLogger {
    FILE *file;
    wchar_t *path;
    bool mirror_to_console;
    bool rotating;
    CRITICAL_SECTION lock;
    bool lock_initialized;
    uint64_t sequence;
    uint64_t bytes_written;
    uint64_t max_bytes;
    unsigned int generations;
    uint64_t truncated_lines;
    uint64_t write_failures;
    uint64_t rotation_failures;
    uint8_t chain[AC_SHA256_DIGEST_SIZE];
} AcLogger;

typedef struct AcCollectorAttestation {
    char challenge_id[AC_ATTESTATION_CHALLENGE_HEX_SIZE];
    char server_session_id[33];
    char collector_version[64];
    char collector_build_id[AC_SHA256_HEX_SIZE];
    char nonce_sha256[AC_SHA256_HEX_SIZE];
    char file_sha256[AC_SHA256_HEX_SIZE];
    char expected_mapped_sha256[AC_SHA256_HEX_SIZE];
    char observed_mapped_sha256[AC_SHA256_HEX_SIZE];
    char response_sha256[AC_SHA256_HEX_SIZE];
    AcAttestedManifestFormat manifest_format;
    uint64_t manifest_sequence;
    char manifest_build_id[AC_SHA256_HEX_SIZE];
    char manifest_sha256[AC_SHA256_HEX_SIZE];
    size_t executable_sections;
    uint64_t executable_bytes;
    bool mapped_matches_disk;
    bool complete;
} AcCollectorAttestation;

typedef struct AcModule {
    uintptr_t base;
    size_t size;
    wchar_t path[MAX_PATH];
} AcModule;

typedef struct AcModuleList {
    AcModule *items;
    size_t count;
    size_t capacity;
    bool truncated;
} AcModuleList;

typedef enum AcDispatchWatchKind {
    AC_DISPATCH_FUNCTION_POINTER = 1,
    AC_DISPATCH_OBJECT_VTABLE = 2
} AcDispatchWatchKind;

typedef struct AcDispatchWatch {
    wchar_t module_name[128];
    uint32_t slot_rva;
    uint32_t entry_count;
    AcDispatchWatchKind kind;
} AcDispatchWatch;

typedef struct AcPolicy {
    const wchar_t *allow_roots[AC_MAX_ALLOW_ROOTS];
    size_t allow_root_count;
    uint64_t probe_budget_bytes;
    uint64_t scan_budget_ms;
    uint64_t repeat_interval_ms;
    uint64_t integrity_budget_bytes;
    uint64_t integrity_max_file_bytes;
    uint64_t integrity_baseline_budget_bytes;
    size_t max_regions;
    bool hash_unknown_modules;
    bool probe_region_content;
    bool verify_module_integrity;
    const AcManifest *manifest;
    AcDispatchWatch dispatch_watches[AC_MAX_DISPATCH_WATCHES];
    size_t dispatch_watch_count;
} AcPolicy;

/* One compared range: an executable section, or a read-only control table
   (exception directory, SafeSEH, CFG, EH continuation or TLS callbacks).
   `name` is the section the range starts in. */
typedef struct AcIntegritySection {
    char name[AC_PE_SECTION_NAME_SIZE];
    uint32_t rva;
    uint32_t size;
    uint32_t block_count;
    uint8_t *block_hashes;
    AcPeTableKind table;
    uint32_t entry_size;
} AcIntegritySection;

typedef struct AcIntegrityBaseline {
    wchar_t path[MAX_PATH];
    uint64_t path_hash;
    uintptr_t base;
    uint64_t file_size;
    uint64_t file_time;
    uint64_t file_index;
    uint64_t allocated_bytes;
    uint64_t unavailable_since_scan_id;
    uint32_t volume_serial;
    uint32_t size_of_image;
    uint32_t export_table_rva;
    uint32_t export_count;
    uint32_t *export_rvas;
    uint32_t *iat_slot_rvas;
    uint8_t *iat_delay_load;
    uint32_t iat_slot_count;
    AcIntegritySection *sections;
    size_t section_count;
    AcPeMask mask;
    /* Load config, TLS and exception metadata from the file, and the
       relocated on-disk value of each loader-written function pointer. */
    AcPeRuntimeMetadata runtime;
    uint64_t slot_expected[AC_PE_MAX_LOADER_SLOTS];
    uint8_t file_sha256[AC_SHA256_DIGEST_SIZE];
    bool is_64bit;
    bool ready;
    bool unavailable;
    bool identity_reported;
    bool manifest_reported;
    const char *unavailable_reason;
} AcIntegrityBaseline;

typedef struct AcIntegrityCache {
    AcIntegrityBaseline *items;
    size_t count;
    size_t capacity;
    uint64_t bytes_allocated;
} AcIntegrityCache;

typedef struct AcScanStats {
    size_t module_count;
    size_t modules_outside_roots;
    size_t regions_visited;
    size_t executable_region_count;
    size_t suspicious_region_count;
    size_t query_failures;
    size_t read_failures;
    uint64_t probe_bytes;
    uint64_t duration_ms;
    uint64_t emitted;
    uint64_t suppressed;
    size_t integrity_modules_checked;
    size_t integrity_modules_unavailable;
    size_t integrity_blocks_checked;
    size_t integrity_blocks_modified;
    size_t integrity_unreadable_blocks;
    size_t integrity_iat_slots_checked;
    size_t integrity_iat_hooks;
    size_t integrity_export_slots_checked;
    size_t integrity_export_hooks;
    size_t integrity_modules_partial;
    size_t integrity_modules_skipped;
    size_t integrity_file_changes;
    size_t integrity_hotpatches;
    size_t integrity_guard_slots_checked;
    size_t integrity_guard_hooks;
    size_t dispatch_slots_checked;
    size_t dispatch_targets_suspicious;
    size_t dispatch_targets_unavailable;
    size_t region_events_omitted;
    uint64_t integrity_bytes;
    uint64_t coverage_epoch;
    uint64_t coverage_epoch_regions_visited;
    uint64_t coverage_oldest_unvisited_ms;
    size_t regions_deferred;
    bool region_scan_truncated;
    bool coverage_complete;
    bool coverage_random_source_available;
} AcScanStats;

typedef struct AcContext {
    AcLogger *logger;
    AcPolicy policy;
    AcModuleList modules;
    AcRangeIndex module_ranges;
    AcDedup dedup;
    AcIntegrityCache integrity;
    size_t integrity_cursor;
    uintptr_t region_cursor;
    uintptr_t region_epoch_anchor;
    uint64_t coverage_epoch;
    uint64_t coverage_epoch_started_ms;
    uint64_t coverage_epoch_regions_visited;
    uint64_t region_finding_cursor;
    bool region_epoch_wrapped;
    bool region_cursor_initialized;
    bool coverage_random_source_available;
    bool coverage_random_failure_reported;
    uint8_t probe_buffer[AC_PROBE_BYTES];
    uint8_t integrity_block[AC_INTEGRITY_BLOCK_SIZE];
    uint8_t integrity_expected[AC_INTEGRITY_BLOCK_SIZE];
    uint64_t scans_completed;
    uint64_t perf_budget_breaches;
} AcContext;

typedef struct AcTarget {
    HANDLE process;
    DWORD pid;
    DWORD granted_access;
    uint64_t start_time;
    wchar_t *image_path;
    wchar_t *directory;
} AcTarget;

typedef enum AcConfiguredState {
    AC_CONFIGURED_UNKNOWN = -1,
    AC_CONFIGURED_DISABLED = 0,
    AC_CONFIGURED_ENABLED = 1
} AcConfiguredState;

typedef struct AcRuntimeKernelPosture {
    uint32_t code_integrity_options;
    AcConfiguredState secure_boot;
    bool query_complete;
    bool code_integrity_enabled;
    bool test_signing_allowed;
    bool debug_mode_enabled;
    bool hvci_kernel_enforced;
} AcRuntimeKernelPosture;

typedef struct AcOverlayFeatures {
    bool topmost;
    bool transparent;
    bool layered;
    bool no_activate;
    bool ui_access;
    bool capture_excluded;
    uint32_t overlap_per_mille;
} AcOverlayFeatures;

typedef struct AcThreatScanStats {
    size_t processes_visited;
    size_t device_names_visited;
    size_t native_device_names_visited;
    size_t windows_visited;
    size_t indicators_observed;
    size_t overlay_candidates;
    size_t indirect_dispatch_candidates;
    size_t events_emitted;
    size_t events_suppressed;
    bool process_inventory_complete;
    bool device_inventory_complete;
    bool native_device_inventory_complete;
    bool window_inventory_complete;
} AcThreatScanStats;

typedef struct AcThreatSensor {
    AcDedup dedup;
    bool posture_reported;
    bool driver_snapshot_reported;
    bool input_posture_reported;
} AcThreatSensor;

typedef struct AcKernelImageObservation {
    uint64_t sequence;
    uint64_t image_base;
    uint64_t image_size;
} AcKernelImageObservation;

/*
 * How the collector resolved the start address of a thread the driver
 * reported. Zero is RESOLVED so a zeroed observation keeps its old meaning.
 */
typedef enum AcThreadStartStatus {
    AC_THREAD_START_RESOLVED = 0,
    AC_THREAD_START_THREAD_EXITED = 1,
    AC_THREAD_START_ACCESS_DENIED = 2,
    AC_THREAD_START_QUERY_FAILED = 3,
    AC_THREAD_START_TID_REUSED = 4
} AcThreadStartStatus;

typedef struct AcKernelThreadObservation {
    uint64_t sequence;
    uint64_t start_address;
    uint32_t thread_id;
    uint32_t creator_pid;
    uint32_t start_status;
    uint32_t observed_owner_pid;
} AcKernelThreadObservation;

typedef struct AcKernelClient {
    HANDLE device;
    AcDriverVersion version;
    uint64_t last_dropped;
    uint64_t last_sequence;
    uint64_t sequence_events_missing;
    uint64_t image_observations_omitted;
    uint64_t thread_observations_omitted;
    uint64_t session_id;
    size_t image_observation_count;
    size_t thread_observation_count;
    uint32_t last_callbacks_active;
    bool callback_state_initialized;
    bool queue_saturated;
    bool telemetry_complete;
    bool session_registered;
    bool correlation_random_source_available;
    AcKernelImageObservation image_observations[
        AC_KERNEL_MAX_IMAGE_OBSERVATIONS];
    AcKernelThreadObservation thread_observations[
        AC_KERNEL_MAX_THREAD_OBSERVATIONS];
} AcKernelClient;

bool ac_logger_open(
    AcLogger *logger,
    const wchar_t *path,
    bool mirror_to_console,
    uint64_t max_bytes,
    unsigned int generations);
void ac_logger_close(AcLogger *logger);
void ac_log_event(
    AcLogger *logger,
    AcSeverity severity,
    const char *event,
    DWORD pid,
    const char *details_json);
void ac_log_win32_error(
    AcLogger *logger,
    const char *event,
    DWORD pid,
    DWORD error_code);
void ac_log_win32_error_severity(
    AcLogger *logger,
    AcSeverity severity,
    const char *event,
    DWORD pid,
    DWORD error_code);

/*
 * Measures this executable's mapped code and answers a server challenge.
 * `manifest` is the manifest files are authorized with; NULL, or one that was
 * not accepted, is attested as "no manifest loaded".
 */
bool ac_collector_attest(
    const wchar_t *challenge_id,
    const wchar_t *nonce,
    const wchar_t *server_session_id,
    const AcManifest *manifest,
    AcCollectorAttestation *result);
void ac_log_collector_attestation(
    AcLogger *logger,
    DWORD target_pid,
    uint64_t scan_id,
    const AcCollectorAttestation *result);

bool ac_find_process_by_name(
    const wchar_t *name,
    DWORD *pid_out,
    size_t *match_count_out);
HANDLE ac_open_process_for_scan(DWORD pid, DWORD *granted_access_out);
bool ac_get_process_path(HANDLE process, wchar_t **path_out);
bool ac_get_process_start_time(HANDLE process, uint64_t *start_time_out);
bool ac_get_parent_directory(const wchar_t *path, wchar_t **directory_out);
bool ac_process_image_matches_name(const wchar_t *image_path, const wchar_t *name);

const char *ac_known_threat_process_indicator(
    const wchar_t *image_name,
    AcSeverity *severity_out);
const char *ac_known_threat_device_indicator(
    const wchar_t *device_name,
    AcSeverity *severity_out);
AcSeverity ac_security_posture_severity(
    AcConfiguredState vulnerable_driver_blocklist,
    AcConfiguredState hvci,
    AcConfiguredState vbs,
    AcConfiguredState run_as_ppl);
bool ac_query_runtime_kernel_posture(AcRuntimeKernelPosture *posture);
bool ac_runtime_kernel_posture_secure(const AcRuntimeKernelPosture *posture);
void ac_log_runtime_kernel_posture(
    AcLogger *logger,
    DWORD target_pid,
    const AcRuntimeKernelPosture *posture);
bool ac_overlay_features_suspicious(const AcOverlayFeatures *features);
bool ac_threat_sensor_init(AcThreatSensor *sensor, uint64_t repeat_interval_ms);
void ac_threat_sensor_free(AcThreatSensor *sensor);
void ac_threat_sensor_report_posture(
    AcThreatSensor *sensor,
    AcLogger *logger,
    DWORD target_pid);
void ac_threat_sensor_report_driver_snapshot(
    AcThreatSensor *sensor,
    AcLogger *logger,
    DWORD target_pid,
    const AcManifest *manifest,
    const wchar_t *application_root);
void ac_threat_sensor_report_input_posture(
    AcThreatSensor *sensor,
    AcLogger *logger,
    DWORD target_pid);
void ac_threat_sensor_scan(
    AcThreatSensor *sensor,
    AcLogger *logger,
    DWORD target_pid,
    uint64_t scan_id,
    const AcRangeIndex *module_ranges,
    AcThreatScanStats *stats_out);

void ac_module_list_init(AcModuleList *modules);
void ac_module_list_free(AcModuleList *modules);
bool ac_module_list_push(
    AcModuleList *modules,
    uintptr_t base,
    size_t size,
    const wchar_t *path);
bool ac_collect_modules(DWORD pid, AcModuleList *modules, DWORD *error_out);
bool ac_path_is_under(const wchar_t *path, const wchar_t *directory);
bool ac_path_is_under_any(
    const wchar_t *path,
    const wchar_t **directories,
    size_t directory_count);
bool ac_dispatch_watch_parse(
    const wchar_t *specification,
    AcDispatchWatchKind kind,
    AcDispatchWatch *watch_out);

void ac_policy_init_defaults(AcPolicy *policy);
bool ac_context_init(AcContext *context, AcLogger *logger, const AcPolicy *policy);
void ac_context_free(AcContext *context);
bool ac_scan_process(
    AcContext *context,
    const AcTarget *target,
    uint64_t scan_id,
    AcScanStats *stats_out);

void ac_integrity_cache_init(AcIntegrityCache *cache);
void ac_integrity_cache_free(AcIntegrityCache *cache);
void ac_verify_module_integrity(
    AcContext *context,
    const AcTarget *target,
    uint64_t scan_id,
    AcScanStats *stats);

/* Room for the expected_size / expected_path members of a manifest violation. */
#define AC_MANIFEST_CONSTRAINT_JSON_SIZE (AC_MANIFEST_ENVELOPE_PATH_SIZE * 6u + 96u)

/*
 * `high` for a file that is not listed or whose size or SHA-256 differs;
 * `medium` for an authentic file loaded from an unexpected directory.
 */
AcSeverity ac_manifest_violation_severity(AcManifestMatch match);
/*
 * Writes `"expected_size":<n>,` for a size mismatch or
 * `"expected_path":"<rel>",` (with '/' separators) for a path mismatch, and
 * an empty string otherwise. Each member ends with a comma.
 */
void ac_manifest_constraint_json(
    const AcManifestEntry *entry,
    AcManifestMatch match,
    char *output,
    size_t output_capacity);

/*
 * Room for the signer_*, authenticode_status and signature_source members of
 * a publisher violation.
 */
#define AC_MANIFEST_PUBLISHER_JSON_SIZE (AC_MANIFEST_ENVELOPE_SUBJECT_SIZE * 6u + 256u)

/*
 * Writes `"signer_sha256":...,"signer_subject":...,"authenticode_status":"0x..",
 * "signature_source":...,` for a publisher decision; the signer members are
 * null unless the signature verified, and signature_source is "embedded",
 * "catalog" or null (no signature found, or the check stopped first).
 */
void ac_manifest_publisher_json(
    const AcAuthenticodeResult *result,
    char *output,
    size_t output_capacity);

bool ac_hash_file(const wchar_t *path, char hex_out[AC_SHA256_HEX_SIZE], uint64_t *size_out);
bool ac_wide_to_utf8(const wchar_t *input, char *output, size_t output_capacity);
bool ac_wide_to_utf8_alloc(const wchar_t *input, char **output);
const char *ac_severity_name(AcSeverity severity);

void ac_kernel_client_init(AcKernelClient *client);
bool ac_kernel_client_open(AcKernelClient *client);
void ac_kernel_client_close(AcKernelClient *client);
bool ac_kernel_client_set_target(AcKernelClient *client, DWORD pid);
bool ac_kernel_client_get_stats(
    AcKernelClient *client,
    AcDriverStats *stats_out);
bool ac_kernel_client_observe_sequence(
    AcKernelClient *client,
    uint64_t sequence,
    uint64_t *missing_out);
bool ac_kernel_client_observe_drop_counter(
    AcKernelClient *client,
    uint64_t events_dropped,
    uint64_t *newly_dropped_out);
bool ac_kernel_client_process_stats(
    AcKernelClient *client,
    AcLogger *logger,
    DWORD target_pid,
    const AcDriverStats *stats);
bool ac_kernel_client_drain(
    AcKernelClient *client,
    AcLogger *logger,
    DWORD target_pid,
    uint64_t *events_out);
void ac_kernel_client_correlate_scan(
    AcKernelClient *client,
    AcLogger *logger,
    DWORD target_pid,
    uint64_t scan_id,
    const AcRangeIndex *module_ranges,
    uint64_t *mismatches_out);
void ac_log_kernel_event(AcLogger *logger, const AcDriverEvent *event);
const char *ac_kernel_thread_start_reason(AcThreadStartStatus status);
/*
 * Classifies a thread handle opened for thread_id (NULL when OpenThread
 * failed with open_error) against the target and the driver's creation
 * timestamp (0 skips the time check). Separate from the OpenThread call so
 * tests can pass a handle to a thread of another process.
 */
AcThreadStartStatus ac_kernel_classify_thread_start(
    HANDLE thread,
    DWORD open_error,
    DWORD target_pid,
    uint64_t created_100ns,
    uint64_t *start_address_out,
    DWORD *owner_pid_out);
AcThreadStartStatus ac_kernel_resolve_thread_start(
    DWORD thread_id,
    DWORD target_pid,
    uint64_t created_100ns,
    uint64_t *start_address_out,
    DWORD *owner_pid_out);
const char *ac_kernel_registration_failure_reason(
    DWORD error,
    bool target_exited);

#endif
