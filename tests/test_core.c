#include "ac.h"

#include <fcntl.h>
#include <io.h>
#include <share.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <wchar.h>

static int g_failures = 0;
/* Set by a test case that cannot run on this host (see AC_TEST_SKIPPED). */
static const char *g_skip_reason = NULL;

/* Exit code of a skipped test case; CTest reports it as skipped. */
#define AC_TEST_SKIPPED 77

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

static void test_path_boundaries(void)
{
    AC_CHECK(ac_path_is_under(
        L"C:\\Games\\Example\\bin\\game.dll",
        L"C:\\Games\\Example"));
    AC_CHECK(ac_path_is_under(
        L"c:\\windows\\system32\\kernel32.dll",
        L"C:\\Windows\\"));
    AC_CHECK(ac_path_is_under(L"C:\\Games\\Example", L"C:\\Games\\Example"));
    AC_CHECK(!ac_path_is_under(
        L"C:\\Games\\Example-Evil\\payload.dll",
        L"C:\\Games\\Example"));
    AC_CHECK(!ac_path_is_under(L"C:\\Games\\Example", L""));
    AC_CHECK(!ac_path_is_under(NULL, L"C:\\Games"));
}

static void test_allow_roots(void)
{
    const wchar_t *roots[3];

    roots[0] = L"C:\\Games\\Example";
    roots[1] = L"C:\\Windows";
    roots[2] = L"C:\\Program Files";

    AC_CHECK(ac_path_is_under_any(L"C:\\Windows\\System32\\ntdll.dll", roots, 3u));
    AC_CHECK(ac_path_is_under_any(L"C:\\Program Files\\Overlay\\hook.dll", roots, 3u));
    AC_CHECK(!ac_path_is_under_any(L"C:\\Users\\a\\AppData\\cheat.dll", roots, 3u));
    AC_CHECK(!ac_path_is_under_any(L"C:\\Windows\\System32\\ntdll.dll", roots, 0));
}

static void test_module_list_and_ranges(void)
{
    AcModuleList modules;
    AcRangeIndex index;
    size_t position;

    ac_module_list_init(&modules);
    AC_CHECK(ac_module_list_push(&modules, 0x10000000u, 0x10000u, L"C:\\Games\\game.exe"));
    AC_CHECK(ac_module_list_push(&modules, 0x20000000u, 0x2000u, L"C:\\Windows\\ntdll.dll"));
    AC_CHECK(modules.count == 2u);
    AC_CHECK(wcscmp(modules.items[0].path, L"C:\\Games\\game.exe") == 0);

    for (position = 0; position < 500u; ++position) {
        AC_CHECK(ac_module_list_push(
            &modules,
            (uintptr_t)0x40000000u + position * 0x10000u,
            0x1000u,
            L"C:\\Windows\\System32\\filler.dll"));
    }
    AC_CHECK(modules.count == 502u);
    AC_CHECK(!modules.truncated);

    ac_range_index_init(&index);
    for (position = 0; position < modules.count; ++position) {
        AC_CHECK(ac_range_index_add(
            &index,
            modules.items[position].base,
            modules.items[position].size));
    }
    ac_range_index_finalize(&index);

    AC_CHECK(ac_range_index_contains(&index, 0x10000000u, 0x1000u));
    AC_CHECK(ac_range_index_contains(&index, 0x1000f000u, 0x1000u));
    AC_CHECK(!ac_range_index_contains(&index, 0x0ffff000u, 0x2000u));
    AC_CHECK(!ac_range_index_contains(&index, 0x1000f000u, 0x2000u));
    AC_CHECK(!ac_range_index_contains(&index, 0x30000000u, 0x1000u));

    ac_range_index_free(&index);
    ac_module_list_free(&modules);
    AC_CHECK(modules.items == NULL);
    AC_CHECK(modules.count == 0);
}

static void test_parent_directory(void)
{
    wchar_t *directory = NULL;

    AC_CHECK(ac_get_parent_directory(L"C:\\Games\\Example\\game.exe", &directory));
    if (directory != NULL) {
        AC_CHECK(wcscmp(directory, L"C:\\Games\\Example") == 0);
        free(directory);
        directory = NULL;
    }

    AC_CHECK(ac_get_parent_directory(L"C:\\game.exe", &directory));
    if (directory != NULL) {
        AC_CHECK(wcscmp(directory, L"C:\\") == 0);
        free(directory);
        directory = NULL;
    }

    AC_CHECK(!ac_get_parent_directory(L"game.exe", &directory));
    AC_CHECK(directory == NULL);
}

static void test_image_name_matching(void)
{
    AC_CHECK(ac_process_image_matches_name(L"C:\\Games\\Example\\game.exe", L"game.exe"));
    AC_CHECK(ac_process_image_matches_name(L"C:\\Games\\Example\\GAME.EXE", L"game.exe"));
    AC_CHECK(!ac_process_image_matches_name(L"C:\\Games\\Example\\other.exe", L"game.exe"));
    AC_CHECK(!ac_process_image_matches_name(L"C:\\Games\\game.exe.bak", L"game.exe"));
}

static void test_wide_to_utf8(void)
{
    char buffer[64];

    AC_CHECK(ac_wide_to_utf8(L"C:\\Games", buffer, sizeof(buffer)));
    AC_CHECK(strcmp(buffer, "C:\\Games") == 0);
    AC_CHECK(!ac_wide_to_utf8(NULL, buffer, sizeof(buffer)));
}

static void test_threat_process_indicators(void)
{
    AcSeverity severity = AC_SEVERITY_INFO;
    const char *indicator;

    indicator = ac_known_threat_process_indicator(
        L"DragonBurn-kernel.exe",
        &severity);
    AC_CHECK(indicator != NULL);
    AC_CHECK(strcmp(indicator, "dragonburn_kernel_mapper_image") == 0);
    AC_CHECK(severity == AC_SEVERITY_HIGH);

    indicator = ac_known_threat_process_indicator(
        L"DRAGONBURN-USERMODE.EXE",
        &severity);
    AC_CHECK(indicator != NULL);
    AC_CHECK(strcmp(indicator, "dragonburn_user_client_image") == 0);
    AC_CHECK(severity == AC_SEVERITY_HIGH);

    indicator = ac_known_threat_process_indicator(L"DragonBurn.exe", &severity);
    AC_CHECK(indicator != NULL);
    AC_CHECK(severity == AC_SEVERITY_MEDIUM);
    AC_CHECK(ac_known_threat_process_indicator(L"game.exe", &severity) == NULL);
    AC_CHECK(severity == AC_SEVERITY_INFO);
    AC_CHECK(ac_known_threat_process_indicator(NULL, &severity) == NULL);
}

static void test_threat_device_indicators(void)
{
    AcSeverity severity = AC_SEVERITY_INFO;
    const char *indicator;

    indicator = ac_known_threat_device_indicator(L"DragonBurn-kmd", &severity);
    AC_CHECK(indicator != NULL);
    AC_CHECK(strcmp(indicator, "dragonburn_kernel_device") == 0);
    AC_CHECK(severity == AC_SEVERITY_HIGH);

    indicator = ac_known_threat_device_indicator(L"NAL", &severity);
    AC_CHECK(indicator != NULL);
    AC_CHECK(strcmp(indicator, "intel_vulnerable_driver_device") == 0);
    AC_CHECK(severity == AC_SEVERITY_MEDIUM);

    indicator = ac_known_threat_device_indicator(L"valthrun", &severity);
    AC_CHECK(indicator != NULL);
    AC_CHECK(strcmp(indicator, "valthrun_native_kernel_device") == 0);
    AC_CHECK(severity == AC_SEVERITY_HIGH);

    AC_CHECK(ac_known_threat_device_indicator(L"AcTelemetry", &severity) == NULL);
    AC_CHECK(severity == AC_SEVERITY_INFO);
    AC_CHECK(ac_known_threat_device_indicator(NULL, &severity) == NULL);
}

static void test_threat_posture_classification(void)
{
    AC_CHECK(ac_security_posture_severity(
        AC_CONFIGURED_DISABLED,
        AC_CONFIGURED_ENABLED,
        AC_CONFIGURED_ENABLED,
        AC_CONFIGURED_ENABLED) == AC_SEVERITY_HIGH);
    AC_CHECK(ac_security_posture_severity(
        AC_CONFIGURED_ENABLED,
        AC_CONFIGURED_DISABLED,
        AC_CONFIGURED_ENABLED,
        AC_CONFIGURED_ENABLED) == AC_SEVERITY_MEDIUM);
    AC_CHECK(ac_security_posture_severity(
        AC_CONFIGURED_ENABLED,
        AC_CONFIGURED_ENABLED,
        AC_CONFIGURED_DISABLED,
        AC_CONFIGURED_ENABLED) == AC_SEVERITY_MEDIUM);
    AC_CHECK(ac_security_posture_severity(
        AC_CONFIGURED_ENABLED,
        AC_CONFIGURED_ENABLED,
        AC_CONFIGURED_ENABLED,
        AC_CONFIGURED_DISABLED) == AC_SEVERITY_LOW);
    AC_CHECK(ac_security_posture_severity(
        AC_CONFIGURED_UNKNOWN,
        AC_CONFIGURED_UNKNOWN,
        AC_CONFIGURED_UNKNOWN,
        AC_CONFIGURED_UNKNOWN) == AC_SEVERITY_INFO);
}

static void test_runtime_kernel_posture_classification(void)
{
    AcRuntimeKernelPosture posture;

    memset(&posture, 0, sizeof(posture));
    posture.query_complete = true;
    posture.secure_boot = AC_CONFIGURED_ENABLED;
    posture.code_integrity_enabled = true;
    posture.hvci_kernel_enforced = true;
    AC_CHECK(ac_runtime_kernel_posture_secure(&posture));

    posture.test_signing_allowed = true;
    AC_CHECK(!ac_runtime_kernel_posture_secure(&posture));
    posture.test_signing_allowed = false;
    posture.debug_mode_enabled = true;
    AC_CHECK(!ac_runtime_kernel_posture_secure(&posture));
    posture.debug_mode_enabled = false;
    posture.secure_boot = AC_CONFIGURED_UNKNOWN;
    AC_CHECK(!ac_runtime_kernel_posture_secure(&posture));
    AC_CHECK(!ac_runtime_kernel_posture_secure(NULL));
}

static void test_threat_overlay_classification(void)
{
    AcOverlayFeatures features;

    memset(&features, 0, sizeof(features));
    features.topmost = true;
    features.transparent = true;
    features.no_activate = true;
    features.ui_access = true;
    features.overlap_per_mille = 1000u;
    AC_CHECK(ac_overlay_features_suspicious(&features));

    features.ui_access = false;
    features.capture_excluded = true;
    features.layered = true;
    AC_CHECK(ac_overlay_features_suspicious(&features));

    features.capture_excluded = false;
    AC_CHECK(!ac_overlay_features_suspicious(&features));
    features.ui_access = true;
    features.overlap_per_mille = 849u;
    AC_CHECK(!ac_overlay_features_suspicious(&features));
    features.overlap_per_mille = 1000u;
    features.transparent = false;
    AC_CHECK(!ac_overlay_features_suspicious(&features));
    AC_CHECK(!ac_overlay_features_suspicious(NULL));
}

static bool ac_hex_to_bytes(const char *hex, uint8_t *output, size_t count)
{
    size_t index;

    for (index = 0; index < count; ++index) {
        unsigned int value = 0;

        if (sscanf(hex + index * 2u, "%2x", &value) != 1) {
            return false;
        }
        output[index] = (uint8_t)value;
    }
    return true;
}

static bool ac_temp_log_path(wchar_t *buffer, size_t capacity, const wchar_t *stem)
{
    wchar_t directory[MAX_PATH];
    const DWORD length =
        GetTempPathW((DWORD)(sizeof(directory) / sizeof(directory[0])), directory);

    if (length == 0 || length >= sizeof(directory) / sizeof(directory[0])) {
        return false;
    }
    return swprintf(
               buffer,
               capacity,
               L"%ls%ls-%lu.jsonl",
               directory,
               stem,
               (unsigned long)GetCurrentProcessId()) > 0;
}

static void test_log_chain_is_verifiable(void)
{
    AcLogger logger;
    wchar_t path[MAX_PATH];
    const size_t line_capacity = 32768u;
    char *line;
    uint8_t chain[AC_SHA256_DIGEST_SIZE];
    FILE *file;
    unsigned int line_count = 0;
    uint64_t expected_sequence = 1u;
    bool seeded = false;

    if (!ac_temp_log_path(path, sizeof(path) / sizeof(path[0]), L"ac-chain")) {
        AC_CHECK(false);
        return;
    }
    (void)_wremove(path);

    AC_CHECK(ac_logger_open(&logger, path, false, 0, 0));
    ac_log_event(&logger, AC_SEVERITY_LOW, "unit_test", 4321u, "{\"index\":1}");
    ac_log_event(&logger, AC_SEVERITY_HIGH, "unit_test", 4321u, "{\"index\":2,\"q\":\"a b\"}");
    ac_log_win32_error(&logger, "unit_test_error", 4321u, ERROR_ACCESS_DENIED);
    ac_logger_close(&logger);

    file = _wfopen(path, L"rb");
    AC_CHECK(file != NULL);
    if (file == NULL) {
        return;
    }

    line = (char *)malloc(line_capacity);
    AC_CHECK(line != NULL);
    if (line == NULL) {
        (void)fclose(file);
        (void)_wremove(path);
        return;
    }

    while (fgets(line, (int)line_capacity, file) != NULL) {
        AcSha256 hash;
        uint8_t computed[AC_SHA256_DIGEST_SIZE];
        char computed_hex[AC_SHA256_HEX_SIZE];
        char *marker;
        char *sequence_field;
        size_t length = strlen(line);

        while (length > 0 && (line[length - 1] == '\n' || line[length - 1] == '\r')) {
            line[--length] = '\0';
        }
        if (length == 0) {
            continue;
        }

        AC_CHECK(line[0] == '{');
        AC_CHECK(line[length - 1] == '}');

        sequence_field = strstr(line, "\"seq\":");
        AC_CHECK(sequence_field != NULL);
        if (sequence_field != NULL) {
            AC_CHECK(strtoull(sequence_field + 6u, NULL, 10) == expected_sequence);
        }

        marker = strstr(line, ",\"chain\":\"");
        AC_CHECK(marker != NULL);
        if (marker == NULL) {
            break;
        }

        if (!seeded) {
            char *seed = strstr(line, "\"chain_seed\":\"");

            AC_CHECK(seed != NULL);
            if (seed == NULL) {
                break;
            }
            AC_CHECK(ac_hex_to_bytes(seed + 14u, chain, sizeof(chain)));
            seeded = true;
        }

        ac_sha256_init(&hash);
        ac_sha256_update(&hash, chain, sizeof(chain));
        ac_sha256_update(&hash, line, (size_t)(marker - line));
        ac_sha256_final(&hash, computed);
        ac_sha256_to_hex(computed, computed_hex);

        AC_CHECK(strncmp(marker + 10u, computed_hex, AC_SHA256_DIGEST_SIZE * 2u) == 0);
        memcpy(chain, computed, sizeof(chain));

        ++line_count;
        ++expected_sequence;
    }

    (void)fclose(file);
    free(line);
    AC_CHECK(line_count == 4u);
    (void)_wremove(path);
}

static void test_log_rotation(void)
{
    AcLogger logger;
    wchar_t path[MAX_PATH];
    wchar_t rotated[MAX_PATH + 8];
    unsigned int index;

    if (!ac_temp_log_path(path, sizeof(path) / sizeof(path[0]), L"ac-rotate")) {
        AC_CHECK(false);
        return;
    }
    (void)swprintf(rotated, sizeof(rotated) / sizeof(rotated[0]), L"%ls.1", path);
    (void)_wremove(path);
    (void)_wremove(rotated);

    AC_CHECK(ac_logger_open(&logger, path, false, 2048u, 2u));
    for (index = 0; index < 200u; ++index) {
        ac_log_event(
            &logger,
            AC_SEVERITY_INFO,
            "rotation_probe",
            index,
            "{\"filler\":\"xxxxxxxxxxxxxxxx\"}");
    }
    AC_CHECK(logger.bytes_written <= 4096u);
    ac_logger_close(&logger);

    AC_CHECK(_waccess(rotated, 0) == 0);
    AC_CHECK(_waccess(path, 0) == 0);

    (void)_wremove(path);
    (void)_wremove(rotated);
    (void)swprintf(rotated, sizeof(rotated) / sizeof(rotated[0]), L"%ls.2", path);
    (void)_wremove(rotated);
}

typedef struct AcTestLogState {
    uint8_t chain[AC_SHA256_DIGEST_SIZE];
    bool seeded;
    uint64_t next_sequence;
    unsigned int lines;
    unsigned int segment_markers;
    unsigned int rotation_failed_events;
} AcTestLogState;

/*
 * Verifies one log file against the running chain and sequence in state; the
 * first record seen must carry the chain seed. Returns false on any break.
 */
static bool ac_test_verify_log_file(const wchar_t *path, AcTestLogState *state)
{
    const size_t line_capacity = 32768u;
    FILE *file;
    char *line;
    bool ok = true;

    file = _wfopen(path, L"rb");
    if (file == NULL) {
        return false;
    }
    line = (char *)malloc(line_capacity);
    if (line == NULL) {
        (void)fclose(file);
        return false;
    }

    while (ok && fgets(line, (int)line_capacity, file) != NULL) {
        AcSha256 hash;
        uint8_t computed[AC_SHA256_DIGEST_SIZE];
        char computed_hex[AC_SHA256_HEX_SIZE];
        const char *marker;
        const char *sequence_field;
        size_t length = strlen(line);

        while (length > 0 && (line[length - 1] == '\n' || line[length - 1] == '\r')) {
            line[--length] = '\0';
        }
        if (length == 0) {
            continue;
        }

        sequence_field = strstr(line, "\"seq\":");
        marker = strstr(line, ",\"chain\":\"");
        if (line[0] != '{' || line[length - 1] != '}' || sequence_field == NULL ||
            marker == NULL ||
            strtoull(sequence_field + 6u, NULL, 10) != state->next_sequence) {
            ok = false;
            break;
        }
        if (!state->seeded) {
            const char *seed = strstr(line, "\"chain_seed\":\"");

            if (seed == NULL ||
                !ac_hex_to_bytes(seed + 14u, state->chain, sizeof(state->chain))) {
                ok = false;
                break;
            }
            state->seeded = true;
        }

        ac_sha256_init(&hash);
        ac_sha256_update(&hash, state->chain, sizeof(state->chain));
        ac_sha256_update(&hash, line, (size_t)(marker - line));
        ac_sha256_final(&hash, computed);
        ac_sha256_to_hex(computed, computed_hex);
        if (strncmp(marker + 10u, computed_hex, AC_SHA256_DIGEST_SIZE * 2u) != 0) {
            ok = false;
            break;
        }
        memcpy(state->chain, computed, sizeof(state->chain));

        if (strstr(line, "\"event\":\"log_segment_opened\"") != NULL) {
            ++state->segment_markers;
        }
        if (strstr(line, "\"event\":\"log_rotation_failed\"") != NULL &&
            strstr(line, "\"reason\":\"rename_failed\"") != NULL) {
            ++state->rotation_failed_events;
        }
        ++state->lines;
        ++state->next_sequence;
    }

    (void)fclose(file);
    free(line);
    return ok;
}

static void ac_test_remove_log_generations(const wchar_t *path, unsigned int generations)
{
    wchar_t rotated[MAX_PATH + 16];
    unsigned int index;

    (void)_wremove(path);
    for (index = 1u; index <= generations; ++index) {
        (void)swprintf(
            rotated, sizeof(rotated) / sizeof(rotated[0]), L"%ls.%u", path, index);
        (void)_wremove(rotated);
    }
}

/*
 * A reader that opened the active log without FILE_SHARE_DELETE, as Python's
 * open() does, makes the rotation rename fail. The logger must keep appending
 * to the active file, report the failure, and rotate once the reader is gone.
 */
static void test_log_rotation_rename_failure(void)
{
    AcLogger logger;
    AcTestLogState state;
    wchar_t path[MAX_PATH];
    wchar_t rotated[MAX_PATH + 16];
    HANDLE reader;
    unsigned int index;

    if (!ac_temp_log_path(path, sizeof(path) / sizeof(path[0]), L"ac-rotate-locked")) {
        AC_CHECK(false);
        return;
    }
    (void)swprintf(rotated, sizeof(rotated) / sizeof(rotated[0]), L"%ls.1", path);
    ac_test_remove_log_generations(path, 2u);

    AC_CHECK(ac_logger_open(&logger, path, false, 2048u, 2u));
    reader = CreateFileW(
        path,
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        NULL);
    AC_CHECK(reader != INVALID_HANDLE_VALUE);
    if (reader == INVALID_HANDLE_VALUE) {
        ac_logger_close(&logger);
        ac_test_remove_log_generations(path, 2u);
        return;
    }

    for (index = 0; index < 100u; ++index) {
        ac_log_event(
            &logger,
            AC_SEVERITY_INFO,
            "rotation_probe",
            index,
            "{\"filler\":\"xxxxxxxxxxxxxxxx\"}");
    }
    AC_CHECK(logger.rotation_failures >= 2u);
    AC_CHECK(logger.write_failures == 0u);
    AC_CHECK(logger.file != NULL);
    AC_CHECK(_waccess(rotated, 0) != 0);

    /* Every record, including the failure reports, is still in the file. */
    memset(&state, 0, sizeof(state));
    state.next_sequence = 1u;
    AC_CHECK(ac_test_verify_log_file(path, &state));
    AC_CHECK(state.next_sequence == logger.sequence + 1u);
    AC_CHECK(state.lines == 101u + (unsigned int)logger.rotation_failures);
    AC_CHECK(state.segment_markers == 1u);
    AC_CHECK(state.rotation_failed_events == (unsigned int)logger.rotation_failures);

    /* With the reader gone, the next threshold rotates. */
    (void)CloseHandle(reader);
    for (index = 0; index < 200u && _waccess(rotated, 0) != 0; ++index) {
        ac_log_event(&logger, AC_SEVERITY_INFO, "rotation_probe", index, "{}");
    }
    AC_CHECK(_waccess(rotated, 0) == 0);
    AC_CHECK(logger.write_failures == 0u);
    ac_logger_close(&logger);

    /* The rotated file holds the whole history and the chain continues. */
    memset(&state, 0, sizeof(state));
    state.next_sequence = 1u;
    AC_CHECK(ac_test_verify_log_file(rotated, &state));
    AC_CHECK(state.segment_markers == 1u);
    AC_CHECK(state.rotation_failed_events == (unsigned int)logger.rotation_failures);
    AC_CHECK(ac_test_verify_log_file(path, &state));
    AC_CHECK(state.segment_markers == 2u);
    AC_CHECK(state.next_sequence == logger.sequence + 1u);

    ac_test_remove_log_generations(path, 2u);
}

static void test_policy_defaults(void)
{
    AcPolicy *policy = (AcPolicy *)calloc(1u, sizeof(*policy));

    AC_CHECK(policy != NULL);
    if (policy == NULL) {
        return;
    }
    ac_policy_init_defaults(policy);
    AC_CHECK(policy->allow_root_count == 0);
    AC_CHECK(policy->probe_budget_bytes > 0);
    AC_CHECK(policy->scan_budget_ms > 0);
    AC_CHECK(policy->max_regions > 0);
    AC_CHECK(policy->hash_unknown_modules);
    AC_CHECK(policy->probe_region_content);
    AC_CHECK(policy->verify_module_integrity);
    AC_CHECK(policy->integrity_budget_bytes > 0);
    AC_CHECK(policy->integrity_max_file_bytes > 0);
    AC_CHECK(policy->integrity_baseline_budget_bytes > 0);
    free(policy);
}

static void test_open_process_uses_read_only_access(void)
{
    DWORD granted = 0;
    HANDLE process = ac_open_process_for_scan(GetCurrentProcessId(), &granted);

    AC_CHECK(process != NULL);
    if (process == NULL) {
        return;
    }

    AC_CHECK((granted & PROCESS_VM_WRITE) == 0);
    AC_CHECK((granted & PROCESS_VM_OPERATION) == 0);
    AC_CHECK((granted & PROCESS_TERMINATE) == 0);
    AC_CHECK((granted & PROCESS_CREATE_THREAD) == 0);
    AC_CHECK((granted & SYNCHRONIZE) != 0);
    AC_CHECK((granted & PROCESS_VM_READ) != 0);
    AC_CHECK(WaitForSingleObject(process, 0) == WAIT_TIMEOUT);

    CloseHandle(process);
}

static void test_scan_of_self_produces_events(void)
{
    AcLogger logger;
    AcContext *context;
    AcPolicy *policy;
    AcTarget target;
    AcScanStats stats;
    wchar_t path[MAX_PATH];
    wchar_t windows_directory[MAX_PATH];

    if (!ac_temp_log_path(path, sizeof(path) / sizeof(path[0]), L"ac-scan")) {
        AC_CHECK(false);
        return;
    }
    (void)_wremove(path);

    context = (AcContext *)calloc(1u, sizeof(*context));
    policy = (AcPolicy *)calloc(1u, sizeof(*policy));
    AC_CHECK(context != NULL);
    AC_CHECK(policy != NULL);
    if (context == NULL || policy == NULL) {
        free(context);
        free(policy);
        return;
    }

    memset(&target, 0, sizeof(target));
    target.pid = GetCurrentProcessId();
    target.process = ac_open_process_for_scan(target.pid, &target.granted_access);
    AC_CHECK(target.process != NULL);
    if (target.process == NULL) {
        free(context);
        free(policy);
        return;
    }

    AC_CHECK(ac_get_process_path(target.process, &target.image_path));
    AC_CHECK(ac_get_parent_directory(target.image_path, &target.directory));

    windows_directory[0] = L'\0';
    (void)GetWindowsDirectoryW(
        windows_directory,
        (UINT)(sizeof(windows_directory) / sizeof(windows_directory[0])));

    ac_policy_init_defaults(policy);
    policy->allow_root_count = 2u;
    policy->allow_roots[0] = target.directory;
    policy->allow_roots[1] = windows_directory;

    AC_CHECK(ac_logger_open(&logger, path, false, 0, 0));
    AC_CHECK(ac_context_init(context, &logger, policy));

    memset(&stats, 0, sizeof(stats));
    AC_CHECK(ac_scan_process(context, &target, 1u, &stats));
    AC_CHECK(stats.module_count > 0);
    AC_CHECK(stats.regions_visited > 0);
    AC_CHECK(stats.executable_region_count > 0);
    AC_CHECK(stats.duration_ms < 60000u);
    AC_CHECK(logger.write_failures == 0);

    ac_context_free(context);
    ac_logger_close(&logger);
    CloseHandle(target.process);
    free(target.image_path);
    free(target.directory);
    free(policy);
    free(context);
    (void)_wremove(path);
}

/* External linkage keeps the compiler from discarding the function whose
   first byte the integrity test deliberately corrupts. */
int ac_test_patch_victim(int value);

int ac_test_patch_victim(int value)
{
    return (value * 7) + 13;
}

typedef struct AcIntegrityFixture {
    AcLogger logger;
    AcContext *context;
    AcPolicy *policy;
    AcTarget target;
    wchar_t log_path[MAX_PATH];
    wchar_t windows_directory[MAX_PATH];
    bool logger_ready;
    bool context_ready;
} AcIntegrityFixture;

static bool ac_test_integrity_setup(AcIntegrityFixture *fixture, const wchar_t *stem)
{
    memset(fixture, 0, sizeof(*fixture));
    fixture->context = (AcContext *)calloc(1u, sizeof(*fixture->context));
    fixture->policy = (AcPolicy *)calloc(1u, sizeof(*fixture->policy));
    if (fixture->context == NULL || fixture->policy == NULL) {
        return false;
    }

    if (!ac_temp_log_path(
            fixture->log_path,
            sizeof(fixture->log_path) / sizeof(fixture->log_path[0]),
            stem)) {
        return false;
    }
    (void)_wremove(fixture->log_path);

    fixture->target.pid = GetCurrentProcessId();
    fixture->target.process = ac_open_process_for_scan(
        fixture->target.pid,
        &fixture->target.granted_access);
    if (fixture->target.process == NULL) {
        return false;
    }

    if (!ac_get_process_path(fixture->target.process, &fixture->target.image_path) ||
        !ac_get_parent_directory(fixture->target.image_path, &fixture->target.directory)) {
        return false;
    }

    fixture->windows_directory[0] = L'\0';
    (void)GetWindowsDirectoryW(
        fixture->windows_directory,
        (UINT)(sizeof(fixture->windows_directory) /
               sizeof(fixture->windows_directory[0])));

    ac_policy_init_defaults(fixture->policy);
    fixture->policy->allow_root_count = 2u;
    fixture->policy->allow_roots[0] = fixture->target.directory;
    fixture->policy->allow_roots[1] = fixture->windows_directory;
    fixture->policy->integrity_budget_bytes = 256ull * 1024ull * 1024ull;
    fixture->policy->probe_region_content = false;
    fixture->policy->hash_unknown_modules = false;
    fixture->policy->repeat_interval_ms = 0;

    if (!ac_logger_open(&fixture->logger, fixture->log_path, false, 0, 0)) {
        return false;
    }
    fixture->logger_ready = true;
    if (!ac_context_init(fixture->context, &fixture->logger, fixture->policy)) {
        return false;
    }

    fixture->context_ready = true;
    return true;
}

static void ac_test_integrity_teardown(AcIntegrityFixture *fixture)
{
    if (fixture->context_ready) {
        ac_context_free(fixture->context);
    }
    if (fixture->logger_ready) {
        ac_logger_close(&fixture->logger);
    }
    if (fixture->target.process != NULL) {
        CloseHandle(fixture->target.process);
    }
    free(fixture->target.image_path);
    free(fixture->target.directory);
    free(fixture->policy);
    free(fixture->context);
    (void)_wremove(fixture->log_path);
}

static bool ac_test_log_contains(const wchar_t *path, const char *needle)
{
    FILE *file = _wfopen(path, L"rb");
    const size_t line_capacity = 32768u;
    char *line;
    bool found = false;

    if (file == NULL) {
        return false;
    }
    line = (char *)malloc(line_capacity);
    if (line == NULL) {
        (void)fclose(file);
        return false;
    }
    while (fgets(line, (int)line_capacity, file) != NULL) {
        if (strstr(line, needle) != NULL) {
            found = true;
            break;
        }
    }
    free(line);
    (void)fclose(file);
    return found;
}

static bool ac_test_log_contains_both(
    const wchar_t *path,
    const char *first,
    const char *second)
{
    FILE *file = _wfopen(path, L"rb");
    const size_t line_capacity = 32768u;
    char *line;
    bool found = false;

    if (file == NULL) {
        return false;
    }
    line = (char *)malloc(line_capacity);
    if (line == NULL) {
        (void)fclose(file);
        return false;
    }
    while (fgets(line, (int)line_capacity, file) != NULL) {
        if (strstr(line, first) != NULL && strstr(line, second) != NULL) {
            found = true;
            break;
        }
    }
    free(line);
    (void)fclose(file);
    return found;
}

static const AcIntegrityBaseline *ac_test_find_integrity_baseline(
    const AcContext *context,
    uintptr_t base,
    const wchar_t *path)
{
    size_t index;

    for (index = 0; index < context->integrity.count; ++index) {
        const AcIntegrityBaseline *baseline = &context->integrity.items[index];

        if (baseline->base == base && _wcsicmp(baseline->path, path) == 0) {
            return baseline;
        }
    }
    return NULL;
}

/* A clean process must produce no section findings: this is the false-positive
   guard for relocation, import and delay-import normalisation. */
static void test_integrity_clean_process_has_no_findings(void)
{
    AcIntegrityFixture fixture;
    AcScanStats stats;
    char path_utf8[MAX_PATH * 3];
    char escaped_path[MAX_PATH * 6];
    char path_needle[MAX_PATH * 6 + 16];

    if (!ac_test_integrity_setup(&fixture, L"ac-int-clean")) {
        AC_CHECK(false);
        ac_test_integrity_teardown(&fixture);
        return;
    }

    memset(&stats, 0, sizeof(stats));
    AC_CHECK(ac_scan_process(fixture.context, &fixture.target, 1u, &stats));

    AC_CHECK(stats.integrity_modules_checked > 0);
    AC_CHECK(stats.integrity_blocks_checked > 0);
    AC_CHECK(stats.integrity_bytes > 0);
    AC_CHECK(stats.integrity_iat_slots_checked > 0);
    AC_CHECK(stats.integrity_iat_hooks == 0);
    AC_CHECK(stats.integrity_export_hooks == 0);
    AC_CHECK(fixture.context->integrity.count > 0);
    AC_CHECK(ac_wide_to_utf8(
        fixture.target.image_path,
        path_utf8,
        sizeof(path_utf8)));
    AC_CHECK(ac_json_escape(path_utf8, escaped_path, sizeof(escaped_path)));
    (void)snprintf(
        path_needle,
        sizeof(path_needle),
        "\"path\":\"%s\"",
        escaped_path);
    AC_CHECK(!ac_test_log_contains_both(
        fixture.log_path,
        "\"event\":\"module_section_modified\"",
        path_needle));
    /* Loader-written guard pointers, TLS index and cookie, and the control
       tables, must also compare clean. */
    AC_CHECK(stats.integrity_guard_slots_checked > 0);
    AC_CHECK(stats.integrity_guard_hooks == 0);
    AC_CHECK(stats.integrity_hotpatches == 0);
    AC_CHECK(!ac_test_log_contains_both(
        fixture.log_path,
        "\"event\":\"module_control_table_modified\"",
        path_needle));
    AC_CHECK(!ac_test_log_contains_both(
        fixture.log_path,
        "\"event\":\"guard_function_pointer_hook\"",
        path_needle));
    AC_CHECK(!ac_test_log_contains_both(
        fixture.log_path,
        "\"event\":\"module_control_table_anomaly\"",
        path_needle));
    AC_CHECK(ac_test_log_contains_both(
        fixture.log_path,
        "\"event\":\"module_identity_observed\"",
        "\"load_config\":\"present\""));

    /* Baselines are cached, so a second pass must not re-read any file. */
    {
        const uintptr_t image_base = (uintptr_t)GetModuleHandleW(NULL);
        const AcIntegrityBaseline *baseline = ac_test_find_integrity_baseline(
            fixture.context,
            image_base,
            fixture.target.image_path);
        uint8_t file_sha256[AC_SHA256_DIGEST_SIZE];
        uint64_t allocated = 0;
        AcScanStats second;

        AC_CHECK(baseline != NULL);
        if (baseline != NULL) {
            allocated = baseline->allocated_bytes;
            memcpy(file_sha256, baseline->file_sha256, sizeof(file_sha256));
        } else {
            memset(file_sha256, 0, sizeof(file_sha256));
        }

        memset(&second, 0, sizeof(second));
        AC_CHECK(ac_scan_process(fixture.context, &fixture.target, 2u, &second));
        baseline = ac_test_find_integrity_baseline(
            fixture.context,
            image_base,
            fixture.target.image_path);
        AC_CHECK(baseline != NULL);
        if (baseline != NULL) {
            AC_CHECK(baseline->allocated_bytes == allocated);
            AC_CHECK(memcmp(
                baseline->file_sha256,
                file_sha256,
                sizeof(file_sha256)) == 0);
        }
        AC_CHECK(second.integrity_blocks_checked > 0);
    }

    ac_test_integrity_teardown(&fixture);
}

/* Acceptance criterion: a single modified instruction byte in .text must be
   reported with the exact RVA it occupies. */
static void test_integrity_reports_patched_text_rva(void)
{
    AcIntegrityFixture fixture;
    AcScanStats before;
    AcScanStats after;
    int (*volatile victim_pointer)(int) = ac_test_patch_victim;
    uint8_t *victim = (uint8_t *)(void *)(uintptr_t)victim_pointer;
    const uintptr_t module_base = (uintptr_t)GetModuleHandleW(NULL);
    const uint32_t victim_rva = (uint32_t)((uintptr_t)victim - module_base);
    DWORD original_protection = 0;
    uint8_t original_byte;
    bool patched = false;
    char needle[64];
    const size_t line_capacity = 32768u;
    char *line = NULL;
    FILE *file;
    bool found_rva = false;
    bool found_event = false;

    if (!ac_test_integrity_setup(&fixture, L"ac-int-patch")) {
        AC_CHECK(false);
        ac_test_integrity_teardown(&fixture);
        return;
    }

    memset(&before, 0, sizeof(before));
    AC_CHECK(ac_scan_process(fixture.context, &fixture.target, 1u, &before));
    AC_CHECK(before.integrity_blocks_checked > 0);

    if (VirtualProtect(victim, 1u, PAGE_EXECUTE_READWRITE, &original_protection)) {
        original_byte = victim[0];
        victim[0] = (uint8_t)(original_byte ^ 0xffu);
        FlushInstructionCache(GetCurrentProcess(), victim, 1u);
        patched = true;

        memset(&after, 0, sizeof(after));
        AC_CHECK(ac_scan_process(fixture.context, &fixture.target, 2u, &after));

        victim[0] = original_byte;
        FlushInstructionCache(GetCurrentProcess(), victim, 1u);
        {
            DWORD restored = 0;
            (void)VirtualProtect(victim, 1u, original_protection, &restored);
        }

        AC_CHECK(after.integrity_blocks_modified > before.integrity_blocks_modified);
    }

    AC_CHECK(patched);
    if (!patched) {
        ac_test_integrity_teardown(&fixture);
        return;
    }

    AC_CHECK(ac_test_patch_victim(3) == 34);

    (void)snprintf(needle, sizeof(needle), "\"modified_rva\":\"0x%08x\"", victim_rva);

    file = _wfopen(fixture.log_path, L"rb");
    AC_CHECK(file != NULL);
    if (file != NULL) {
        line = (char *)malloc(line_capacity);
        AC_CHECK(line != NULL);
        while (line != NULL &&
               fgets(line, (int)line_capacity, file) != NULL) {
            if (strstr(line, "\"event\":\"module_section_modified\"") == NULL) {
                continue;
            }
            found_event = true;
            if (strstr(line, needle) != NULL) {
                found_rva = true;
                AC_CHECK(strstr(line, "\"severity\":\"high\"") != NULL);
                AC_CHECK(strstr(line, "\"expected_sha256\"") != NULL);
                AC_CHECK(strstr(line, "\"observed_sha256\"") != NULL);
                AC_CHECK(strstr(line, "\"verdict\":\"signal_only\"") != NULL);
                break;
            }
        }
        free(line);
        (void)fclose(file);
    }

    AC_CHECK(found_event);
    AC_CHECK(found_rva);

    ac_test_integrity_teardown(&fixture);
}

/* Distinct bodies keep /OPT:ICF from folding the victims into one function. */
int ac_test_hotpatch_victim(int value);
int ac_test_hotpatch_landing(int value);

int ac_test_hotpatch_victim(int value)
{
    return (value * 11) - 5;
}

int ac_test_hotpatch_landing(int value)
{
    return (value ^ 0x5a5a) + 3;
}

/* Reads the test executable from disk and parses its runtime metadata, the
   same way the collector builds a baseline. */
static bool ac_test_own_runtime(
    const AcIntegrityFixture *fixture,
    AcPeImage *image,
    AcPeRuntimeMetadata *runtime,
    uint8_t **data_out)
{
    FILE *file = _wfopen(fixture->target.image_path, L"rb");
    long length;
    uint8_t *data;

    *data_out = NULL;
    if (file == NULL) {
        return false;
    }
    if (fseek(file, 0, SEEK_END) != 0 || (length = ftell(file)) <= 0 ||
        fseek(file, 0, SEEK_SET) != 0) {
        (void)fclose(file);
        return false;
    }
    data = (uint8_t *)malloc((size_t)length);
    if (data == NULL || fread(data, 1u, (size_t)length, file) != (size_t)length) {
        free(data);
        (void)fclose(file);
        return false;
    }
    (void)fclose(file);
    if (ac_pe_parse(data, (size_t)length, image) != AC_PE_OK ||
        ac_pe_parse_runtime_metadata(image, runtime) != AC_PE_OK) {
        free(data);
        return false;
    }
    *data_out = data;
    return true;
}

static bool ac_test_address_is_free(uintptr_t address)
{
    MEMORY_BASIC_INFORMATION information;

    if (VirtualQuery((LPCVOID)address, &information, sizeof(information)) == 0) {
        return true;
    }
    return information.State == MEM_FREE;
}

/* Writes the canonical hot patch (jmp rel32 into the padding, jmp $-5 at the
   entry), scans, and restores the original bytes before returning. */
static bool ac_test_scan_with_hotpatch(
    AcIntegrityFixture *fixture,
    uint8_t *entry,
    int32_t displacement,
    uint64_t scan_id,
    AcScanStats *stats)
{
    uint8_t *padding = entry - AC_PE_HOTPATCH_PADDING;
    uint8_t original[AC_PE_HOTPATCH_WINDOW];
    DWORD protection = 0;
    DWORD ignored = 0;
    bool scanned;

    if (!VirtualProtect(padding, AC_PE_HOTPATCH_WINDOW, PAGE_EXECUTE_READWRITE, &protection)) {
        return false;
    }
    memcpy(original, padding, sizeof(original));
    padding[0] = 0xe9u;
    memcpy(padding + 1u, &displacement, sizeof(displacement));
    /* The entry switch is the last write, as a real hot patch does it. */
    entry[0] = 0xebu;
    entry[1] = 0xf9u;
    FlushInstructionCache(GetCurrentProcess(), padding, AC_PE_HOTPATCH_WINDOW);

    memset(stats, 0, sizeof(*stats));
    scanned = ac_scan_process(fixture->context, &fixture->target, scan_id, stats);

    memcpy(padding, original, sizeof(original));
    FlushInstructionCache(GetCurrentProcess(), padding, AC_PE_HOTPATCH_WINDOW);
    (void)VirtualProtect(padding, AC_PE_HOTPATCH_WINDOW, protection, &ignored);
    return scanned;
}

/* The supported hot-patch form is classified, not reported as a code
   modification, when it jumps into a loaded module; the same bytes jumping
   anywhere else remain a high-severity section finding. */
static void test_integrity_hotpatch_classified(void)
{
    AcIntegrityFixture fixture;
    AcScanStats stats;
    int (*volatile victim_pointer)(int) = ac_test_hotpatch_victim;
    int (*volatile landing_pointer)(int) = ac_test_hotpatch_landing;
    uint8_t *entry = (uint8_t *)(void *)(uintptr_t)victim_pointer;
    const uint8_t *landing = (const uint8_t *)(void *)(uintptr_t)landing_pointer;
    const uintptr_t module_base = (uintptr_t)GetModuleHandleW(NULL);
    const uint32_t entry_rva = (uint32_t)((uintptr_t)entry - module_base);
    static const int64_t outside_offsets[] = {
        -0x10000000ll, -0x20000000ll, 0x40000000ll, -0x40000000ll, 0x60000000ll
    };
    uint8_t fill;
    uint32_t index;
    bool uniform = true;
    char needle[96];
    size_t candidate;
    int32_t outside_displacement = 0;

    if (!ac_test_integrity_setup(&fixture, L"ac-int-hotpatch")) {
        AC_CHECK(false);
        ac_test_integrity_teardown(&fixture);
        return;
    }

    /* anticheat_tests links with /FUNCTIONPADMIN, so the linker leaves at
       least 5 bytes of 0xCC or 0x90 before every function. */
    fill = entry[-1];
    for (index = 1; index <= AC_PE_HOTPATCH_PADDING; ++index) {
        if (entry[-(int)index] != fill) {
            uniform = false;
        }
    }
    if (!uniform || (fill != 0xccu && fill != 0x90u)) {
        fprintf(
            stderr,
            "ac_test_hotpatch_victim has no hot-patch padding: %02x %02x %02x %02x %02x\n",
            entry[-5], entry[-4], entry[-3], entry[-2], entry[-1]);
        AC_CHECK(false);
        ac_test_integrity_teardown(&fixture);
        return;
    }

    memset(&stats, 0, sizeof(stats));
    AC_CHECK(ac_scan_process(fixture.context, &fixture.target, 1u, &stats));
    AC_CHECK(stats.integrity_hotpatches == 0);

    /* Into this module: classified as a hot patch. */
    AC_CHECK(ac_test_scan_with_hotpatch(
        &fixture,
        entry,
        (int32_t)((intptr_t)landing - (intptr_t)entry),
        2u,
        &stats));
    AC_CHECK(stats.integrity_hotpatches > 0);
    AC_CHECK(ac_test_hotpatch_victim(2) == 17);
    (void)snprintf(needle, sizeof(needle), "\"entry_rva\":\"0x%08x\"", entry_rva);
    AC_CHECK(ac_test_log_contains_both(
        fixture.log_path,
        "\"event\":\"module_hotpatch_observed\"",
        needle));
    AC_CHECK(ac_test_log_contains_both(
        fixture.log_path,
        "\"event\":\"module_hotpatch_observed\"",
        "\"reason\":\"hotpatch_into_loaded_module\""));
    (void)snprintf(
        needle,
        sizeof(needle),
        "\"modified_rva\":\"0x%08x\"",
        entry_rva - AC_PE_HOTPATCH_PADDING);
    AC_CHECK(!ac_test_log_contains(fixture.log_path, needle));
    (void)snprintf(needle, sizeof(needle), "\"modified_rva\":\"0x%08x\"", entry_rva);
    AC_CHECK(!ac_test_log_contains(fixture.log_path, needle));

    /* Somewhere no module is mapped: still a code modification. */
    for (candidate = 0; candidate < sizeof(outside_offsets) / sizeof(outside_offsets[0]); ++candidate) {
        /* Unsigned arithmetic: a 32-bit address space simply wraps. */
        const uintptr_t destination =
            module_base + (uintptr_t)(intptr_t)outside_offsets[candidate];

        if (ac_test_address_is_free(destination)) {
            outside_displacement = (int32_t)(uint32_t)(destination - (uintptr_t)entry);
            break;
        }
    }
    AC_CHECK(outside_displacement != 0);
    if (outside_displacement != 0) {
        AC_CHECK(ac_test_scan_with_hotpatch(&fixture, entry, outside_displacement, 3u, &stats));
        AC_CHECK(stats.integrity_blocks_modified > 0);
        AC_CHECK(stats.integrity_hotpatches == 0);
        (void)snprintf(
            needle,
            sizeof(needle),
            "\"modified_rva\":\"0x%08x\"",
            entry_rva - AC_PE_HOTPATCH_PADDING);
        AC_CHECK(ac_test_log_contains_both(
            fixture.log_path,
            "\"pattern\":\"hotpatch_outside_loaded_modules\"",
            needle));
    }
    AC_CHECK(ac_test_hotpatch_victim(2) == 17);

    ac_test_integrity_teardown(&fixture);
}

/* A modified CFG function table entry in memory is reported with the table,
   the entry index and the exact RVA. */
static void test_integrity_control_table_modified(void)
{
    AcIntegrityFixture fixture;
    AcScanStats stats;
    AcPeImage image;
    AcPeRuntimeMetadata runtime;
    uint8_t *file_data = NULL;
    const AcPeControlTable *table = NULL;
    const uintptr_t module_base = (uintptr_t)GetModuleHandleW(NULL);
    uint32_t index;
    uint8_t *address;
    DWORD protection = 0;
    DWORD ignored = 0;
    char needle[96];

    if (!ac_test_integrity_setup(&fixture, L"ac-int-table")) {
        AC_CHECK(false);
        ac_test_integrity_teardown(&fixture);
        return;
    }
    AC_CHECK(ac_test_own_runtime(&fixture, &image, &runtime, &file_data));
    for (index = 0; index < runtime.table_count; ++index) {
        if (runtime.tables[index].kind == AC_PE_TABLE_CFG_FUNCTIONS) {
            table = &runtime.tables[index];
        }
    }
    /* anticheat_tests links with /GUARD:CF. */
    AC_CHECK(table != NULL);
    AC_CHECK(runtime.load_config_status == AC_PE_OK);
    if (table == NULL || table->entry_count < 2u) {
        free(file_data);
        ac_test_integrity_teardown(&fixture);
        return;
    }

    memset(&stats, 0, sizeof(stats));
    AC_CHECK(ac_scan_process(fixture.context, &fixture.target, 1u, &stats));
    AC_CHECK(!ac_test_log_contains(
        fixture.log_path,
        "\"event\":\"module_control_table_modified\""));

    /* Second entry, second byte of its RVA. */
    address = (uint8_t *)(module_base + table->rva + table->entry_size + 1u);
    AC_CHECK(VirtualProtect(address, 1u, PAGE_READWRITE, &protection));
    address[0] ^= 0x01u;
    memset(&stats, 0, sizeof(stats));
    AC_CHECK(ac_scan_process(fixture.context, &fixture.target, 2u, &stats));
    address[0] ^= 0x01u;
    (void)VirtualProtect(address, 1u, protection, &ignored);

    AC_CHECK(stats.integrity_blocks_modified > 0);
    (void)snprintf(
        needle,
        sizeof(needle),
        "\"modified_rva\":\"0x%08x\"",
        table->rva + table->entry_size + 1u);
    AC_CHECK(ac_test_log_contains_both(
        fixture.log_path,
        "\"event\":\"module_control_table_modified\"",
        needle));
    AC_CHECK(ac_test_log_contains_both(
        fixture.log_path,
        "\"table\":\"cfg_function_table\"",
        "\"entry_index\":1,"));

    free(file_data);
    ac_test_integrity_teardown(&fixture);
}

/* Pointing __guard_check_icall_fptr at private memory disables CFG for the
   module; the collector must report it. The replacement is a `ret`, which is
   a valid (permissive) check routine, so the process keeps running. */
static void test_integrity_guard_slot_hook(void)
{
    AcIntegrityFixture fixture;
    AcScanStats stats;
    AcPeImage image;
    AcPeRuntimeMetadata runtime;
    uint8_t *file_data = NULL;
    const AcPeLoaderSlot *slot = NULL;
    const uintptr_t module_base = (uintptr_t)GetModuleHandleW(NULL);
    uint8_t *stub;
    uintptr_t *slot_address;
    uintptr_t original;
    DWORD protection = 0;
    DWORD ignored = 0;
    uint32_t index;

    if (!ac_test_integrity_setup(&fixture, L"ac-int-guard")) {
        AC_CHECK(false);
        ac_test_integrity_teardown(&fixture);
        return;
    }
    AC_CHECK(ac_test_own_runtime(&fixture, &image, &runtime, &file_data));
    for (index = 0; index < runtime.slot_count; ++index) {
        if (runtime.slots[index].kind == AC_PE_SLOT_GUARD_CHECK) {
            slot = &runtime.slots[index];
        }
    }
    AC_CHECK(slot != NULL);
    if (slot == NULL || slot->width != sizeof(uintptr_t)) {
        free(file_data);
        ac_test_integrity_teardown(&fixture);
        return;
    }

    memset(&stats, 0, sizeof(stats));
    AC_CHECK(ac_scan_process(fixture.context, &fixture.target, 1u, &stats));
    AC_CHECK(stats.integrity_guard_slots_checked > 0);
    AC_CHECK(stats.integrity_guard_hooks == 0);

    stub = (uint8_t *)VirtualAlloc(NULL, 4096u, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    AC_CHECK(stub != NULL);
    if (stub == NULL) {
        free(file_data);
        ac_test_integrity_teardown(&fixture);
        return;
    }
    stub[0] = 0xc3u;
    FlushInstructionCache(GetCurrentProcess(), stub, 1u);

    slot_address = (uintptr_t *)(module_base + slot->rva);
    AC_CHECK(VirtualProtect(slot_address, sizeof(*slot_address), PAGE_READWRITE, &protection));
    original = *slot_address;
    *slot_address = (uintptr_t)stub;
    memset(&stats, 0, sizeof(stats));
    AC_CHECK(ac_scan_process(fixture.context, &fixture.target, 2u, &stats));
    *slot_address = original;
    (void)VirtualProtect(slot_address, sizeof(*slot_address), protection, &ignored);
    (void)VirtualFree(stub, 0, MEM_RELEASE);

    AC_CHECK(stats.integrity_guard_hooks > 0);
    AC_CHECK(ac_test_log_contains_both(
        fixture.log_path,
        "\"event\":\"guard_function_pointer_hook\"",
        "\"slot\":\"guard_check_icall\""));
    AC_CHECK(ac_test_log_contains_both(
        fixture.log_path,
        "\"event\":\"guard_function_pointer_hook\"",
        "\"reason\":\"guard_pointer_outside_loaded_modules\""));

    free(file_data);
    ac_test_integrity_teardown(&fixture);
}

static void test_integrity_reports_every_module_identity(void)
{
    AcIntegrityFixture fixture;
    AcScanStats stats;

    if (!ac_test_integrity_setup(&fixture, L"ac-int-identity")) {
        AC_CHECK(false);
        ac_test_integrity_teardown(&fixture);
        return;
    }

    memset(&stats, 0, sizeof(stats));
    AC_CHECK(ac_scan_process(fixture.context, &fixture.target, 1u, &stats));
    AC_CHECK(stats.integrity_modules_checked > 0);
    AC_CHECK(ac_test_log_contains(
        fixture.log_path,
        "\"event\":\"module_identity_observed\""));
    AC_CHECK(ac_test_log_contains(fixture.log_path, "\"file_sha256\":\""));
    AC_CHECK(ac_test_log_contains(fixture.log_path, "\"file_index\":"));

    ac_test_integrity_teardown(&fixture);
}

static void test_integrity_budget_exhaustion_is_reported(void)
{
    AcIntegrityFixture fixture;
    AcScanStats stats;

    if (!ac_test_integrity_setup(&fixture, L"ac-int-budget")) {
        AC_CHECK(false);
        ac_test_integrity_teardown(&fixture);
        return;
    }

    fixture.context->policy.integrity_budget_bytes = 0;
    memset(&stats, 0, sizeof(stats));
    AC_CHECK(ac_scan_process(fixture.context, &fixture.target, 1u, &stats));
    AC_CHECK(stats.integrity_modules_skipped > 0);
    AC_CHECK(stats.integrity_modules_checked == 0);
    AC_CHECK(ac_test_log_contains(
        fixture.log_path,
        "\"event\":\"scan_coverage_gap\""));
    AC_CHECK(ac_test_log_contains(
        fixture.log_path,
        "\"reason\":\"scan_coverage_incomplete\""));

    ac_test_integrity_teardown(&fixture);
}

static void test_driver_protocol_session_layout(void)
{
    AcDriverTargetRequest request;
    AcDriverStats stats;
    volatile uint32_t protocol_version;
    volatile uint32_t process_handle_event;
    volatile uint32_t thread_created_event;
    volatile uint32_t thread_exited_event;
    volatile uint32_t required_callbacks;
    volatile size_t request_size;
    volatile size_t stats_size;

    memset(&request, 0, sizeof(request));
    memset(&stats, 0, sizeof(stats));
    request.size = (uint32_t)sizeof(request);
    request.protocol_version = AC_DRIVER_PROTOCOL_VERSION;
    request.target_pid = 42u;
    request.session_id = UINT64_C(0x0102030405060708);
    protocol_version = AC_DRIVER_PROTOCOL_VERSION;
    process_handle_event = AC_DRIVER_EVENT_PROCESS_HANDLE;
    thread_created_event = AC_DRIVER_EVENT_THREAD_CREATED;
    thread_exited_event = AC_DRIVER_EVENT_THREAD_EXITED;
    required_callbacks = AC_DRIVER_CALLBACK_REQUIRED;
    request_size = sizeof(request);
    stats_size = sizeof(stats);

    AC_CHECK(protocol_version == 4u);
    AC_CHECK(process_handle_event == 5u);
    AC_CHECK(thread_created_event == 6u);
    AC_CHECK(thread_exited_event == 7u);
    AC_CHECK(required_callbacks == 0x0fu);
    AC_CHECK(request_size == 24u);
    AC_CHECK(stats_size == 56u);
    AC_CHECK(request.session_id != 0);
    AC_CHECK(request.reserved == 0);
}

static void test_kernel_sequence_gap_is_detected(void)
{
    AcKernelClient client;
    uint64_t missing = UINT64_MAX;

    ac_kernel_client_init(&client);
    AC_CHECK(client.telemetry_complete);
    AC_CHECK(ac_kernel_client_observe_sequence(&client, 1u, &missing));
    AC_CHECK(missing == 0);
    AC_CHECK(ac_kernel_client_observe_sequence(&client, 4u, &missing));
    AC_CHECK(missing == 2u);
    AC_CHECK(client.sequence_events_missing == 2u);
    AC_CHECK(!client.telemetry_complete);
    AC_CHECK(!ac_kernel_client_observe_sequence(&client, 4u, &missing));
}

static void test_kernel_drop_counter_is_monotonic(void)
{
    AcKernelClient client;
    AcDriverStats stats;
    AcLogger logger;
    wchar_t path[MAX_PATH];
    uint64_t newly_dropped = UINT64_MAX;

    if (!ac_temp_log_path(
            path,
            sizeof(path) / sizeof(path[0]),
            L"ac-kernel-drop")) {
        AC_CHECK(false);
        return;
    }
    (void)_wremove(path);

    ac_kernel_client_init(&client);
    memset(&stats, 0, sizeof(stats));
    stats.next_sequence = 1u;
    stats.events_dropped = 7u;
    stats.queue_depth = AC_DRIVER_QUEUE_CAPACITY;
    stats.queue_capacity = AC_DRIVER_QUEUE_CAPACITY;
    stats.callbacks_active = AC_DRIVER_CALLBACK_REQUIRED;
    if (!ac_logger_open(&logger, path, false, 0, 0)) {
        AC_CHECK(false);
        return;
    }
    AC_CHECK(ac_kernel_client_process_stats(
        &client,
        &logger,
        GetCurrentProcessId(),
        &stats));
    AC_CHECK(client.last_dropped == 7u);
    AC_CHECK(!client.telemetry_complete);
    ac_logger_close(&logger);
    AC_CHECK(ac_test_log_contains_both(
        path,
        "\"severity\":\"high\"",
        "\"event\":\"kernel_event_queue_overflow\""));
    AC_CHECK(ac_test_log_contains_both(
        path,
        "\"possible_attack\":\"event_flooding\"",
        "\"required_action\":\"invalidate_session_evidence\""));
    AC_CHECK(!ac_kernel_client_observe_drop_counter(
        &client,
        6u,
        &newly_dropped));
    (void)_wremove(path);
}

static void test_kernel_previous_session_abandoned(void)
{
    AcDriverEvent event;
    AcLogger logger;
    wchar_t path[MAX_PATH];
    volatile uint32_t abandoned_flag =
        AC_DRIVER_EVENT_FLAG_PREVIOUS_SESSION_ABANDONED;

    AC_CHECK(abandoned_flag == 0x20u);
    if (!ac_temp_log_path(
            path,
            sizeof(path) / sizeof(path[0]),
            L"ac-kernel-abandoned")) {
        AC_CHECK(false);
        return;
    }
    (void)_wremove(path);
    if (!ac_logger_open(&logger, path, false, 0, 0)) {
        AC_CHECK(false);
        return;
    }

    memset(&event, 0, sizeof(event));
    event.size = (uint32_t)sizeof(event);
    event.protocol_version = AC_DRIVER_PROTOCOL_VERSION;
    event.sequence = 1u;
    event.type = AC_DRIVER_EVENT_TARGET_CHANGED;
    event.process_id = 4242u;
    ac_log_kernel_event(&logger, &event);
    ac_logger_close(&logger);
    AC_CHECK(ac_test_log_contains(
        path,
        "\"event\":\"kernel_target_changed\""));
    AC_CHECK(!ac_test_log_contains(
        path,
        "kernel_previous_session_abandoned"));
    (void)_wremove(path);

    if (!ac_logger_open(&logger, path, false, 0, 0)) {
        AC_CHECK(false);
        return;
    }
    event.flags = AC_DRIVER_EVENT_FLAG_PREVIOUS_SESSION_ABANDONED;
    event.parent_process_id = 1717u;
    event.reserved = 3u;
    ac_log_kernel_event(&logger, &event);
    ac_logger_close(&logger);
    AC_CHECK(ac_test_log_contains_both(
        path,
        "\"severity\":\"high\"",
        "\"event\":\"kernel_previous_session_abandoned\""));
    AC_CHECK(ac_test_log_contains_both(
        path,
        "\"abandoned_owner_pid\":1717",
        "\"sessions_abandoned\":3"));
    AC_CHECK(ac_test_log_contains(
        path,
        "\"possible_attack\":\"collector_termination\""));
    AC_CHECK(ac_test_log_contains(
        path,
        "\"event\":\"kernel_target_changed\""));
    (void)_wremove(path);
}

static void test_kernel_registration_failure_reason(void)
{
    AC_CHECK(strcmp(
        ac_kernel_registration_failure_reason(ERROR_ACCESS_DENIED, true),
        "target_exited") == 0);
    AC_CHECK(strcmp(
        ac_kernel_registration_failure_reason(ERROR_GEN_FAILURE, true),
        "target_exited") == 0);
    AC_CHECK(strcmp(
        ac_kernel_registration_failure_reason(ERROR_ACCESS_DENIED, false),
        "session_conflict") == 0);
    AC_CHECK(strcmp(
        ac_kernel_registration_failure_reason(
            ERROR_INVALID_PARAMETER,
            false),
        "target_not_found") == 0);
    AC_CHECK(strcmp(
        ac_kernel_registration_failure_reason(ERROR_GEN_FAILURE, false),
        "session_registration_rejected") == 0);
}

static void test_kernel_user_module_correlation(void)
{
    AcKernelClient client;
    AcLogger logger;
    AcRangeIndex ranges;
    wchar_t path[MAX_PATH];
    uint64_t mismatches = 0;

    if (!ac_temp_log_path(
            path,
            sizeof(path) / sizeof(path[0]),
            L"ac-kernel-correlation")) {
        AC_CHECK(false);
        return;
    }
    (void)_wremove(path);

    ac_kernel_client_init(&client);
    client.image_observations[0].sequence = 2u;
    client.image_observations[0].image_base = 0x100000u;
    client.image_observations[0].image_size = 0x2000u;
    client.image_observations[1].sequence = 3u;
    client.image_observations[1].image_base = 0x900000u;
    client.image_observations[1].image_size = 0x3000u;
    client.image_observation_count = 2u;

    ac_range_index_init(&ranges);
    if (!ac_range_index_add(&ranges, 0x100000u, 0x2000u)) {
        AC_CHECK(false);
        ac_range_index_free(&ranges);
        return;
    }
    ac_range_index_finalize(&ranges);
    if (!ac_logger_open(&logger, path, false, 0, 0)) {
        AC_CHECK(false);
        ac_range_index_free(&ranges);
        return;
    }

    ac_kernel_client_correlate_scan(
        &client,
        &logger,
        GetCurrentProcessId(),
        9u,
        &ranges,
        &mismatches);

    AC_CHECK(mismatches == 1u);
    AC_CHECK(client.image_observation_count == 0);
    AC_CHECK(!client.telemetry_complete);
    ac_logger_close(&logger);
    AC_CHECK(ac_test_log_contains(
        path,
        "\"event\":\"kernel_user_module_mismatch\""));
    AC_CHECK(ac_test_log_contains_both(
        path,
        "\"event\":\"kernel_user_scan_correlation\"",
        "\"missing_from_user_snapshot\":1"));

    ac_range_index_free(&ranges);
    (void)_wremove(path);
}

static void test_dispatch_watch_pointer_parse(void)
{
    AcDispatchWatch watch;

    AC_CHECK(ac_dispatch_watch_parse(
        L"SDL3.dll+0x1234",
        AC_DISPATCH_FUNCTION_POINTER,
        &watch));
    AC_CHECK(_wcsicmp(watch.module_name, L"SDL3.dll") == 0);
    AC_CHECK(watch.slot_rva == 0x1234u);
    AC_CHECK(watch.entry_count == 1u);
    AC_CHECK(watch.kind == AC_DISPATCH_FUNCTION_POINTER);
}

static void test_dispatch_watch_vtable_parse(void)
{
    AcDispatchWatch watch;

    AC_CHECK(ac_dispatch_watch_parse(
        L"client.dll+4096:12",
        AC_DISPATCH_OBJECT_VTABLE,
        &watch));
    AC_CHECK(_wcsicmp(watch.module_name, L"client.dll") == 0);
    AC_CHECK(watch.slot_rva == 4096u);
    AC_CHECK(watch.entry_count == 12u);
    AC_CHECK(watch.kind == AC_DISPATCH_OBJECT_VTABLE);
}

static void test_dispatch_watch_rejects_invalid_specs(void)
{
    AcDispatchWatch watch;

    AC_CHECK(!ac_dispatch_watch_parse(
        L"client.dll",
        AC_DISPATCH_FUNCTION_POINTER,
        &watch));
    AC_CHECK(!ac_dispatch_watch_parse(
        L"C:\\game\\client.dll+0x10",
        AC_DISPATCH_FUNCTION_POINTER,
        &watch));
    AC_CHECK(!ac_dispatch_watch_parse(
        L"client.dll+0x10:0",
        AC_DISPATCH_OBJECT_VTABLE,
        &watch));
    AC_CHECK(!ac_dispatch_watch_parse(
        L"client.dll+0x10:65",
        AC_DISPATCH_OBJECT_VTABLE,
        &watch));
    AC_CHECK(!ac_dispatch_watch_parse(
        L"client.dll+0x100000000",
        AC_DISPATCH_FUNCTION_POINTER,
        &watch));
}

static bool ac_test_write_text_file(
    const wchar_t *path,
    const char *content)
{
    int descriptor = -1;
    FILE *file;
    const size_t length = strlen(content);

    if (_wsopen_s(
            &descriptor,
            path,
            _O_WRONLY | _O_CREAT | _O_TRUNC | _O_BINARY,
            _SH_DENYRW,
            _S_IREAD | _S_IWRITE) != 0 ||
        descriptor < 0) {
        return false;
    }
    file = _fdopen(descriptor, "wb");
    if (file == NULL) {
        (void)_close(descriptor);
        return false;
    }
    if (fwrite(content, 1u, length, file) != length) {
        (void)fclose(file);
        return false;
    }
    return fclose(file) == 0;
}

static void ac_test_ascii_pin_to_wide(
    const char pin[AC_SHA256_HEX_SIZE],
    wchar_t wide[AC_SHA256_HEX_SIZE])
{
    size_t index;

    for (index = 0; index < AC_SHA256_HEX_SIZE; ++index) {
        wide[index] = (wchar_t)(unsigned char)pin[index];
    }
}

static bool ac_test_create_manifest(
    wchar_t path[MAX_PATH],
    wchar_t pin[AC_SHA256_HEX_SIZE])
{
    static const char content[] =
        "ac-manifest-v1\n"
        "module 0000000000000000000000000000000000000000000000000000000000000000 test.dll\n"
        "driver ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff test.sys\n";
    char digest[AC_SHA256_HEX_SIZE];
    uint64_t size = 0;

    if (!ac_temp_log_path(path, MAX_PATH, L"ac-manifest") ||
        !ac_test_write_text_file(path, content) ||
        !ac_hash_file(path, digest, &size) || size == 0) {
        return false;
    }
    ac_test_ascii_pin_to_wide(digest, pin);
    return true;
}

static void test_manifest_pinned_load_and_match(void)
{
    AcManifest manifest;
    wchar_t path[MAX_PATH];
    wchar_t pin[AC_SHA256_HEX_SIZE];
    uint8_t zero_digest[AC_SHA256_DIGEST_SIZE];
    uint8_t other_digest[AC_SHA256_DIGEST_SIZE];

    ac_manifest_init(&manifest);
    memset(zero_digest, 0, sizeof(zero_digest));
    memset(other_digest, 1, sizeof(other_digest));
    AC_CHECK(ac_test_create_manifest(path, pin));
    AC_CHECK(ac_manifest_load_pinned(&manifest, path, pin));
    AC_CHECK(manifest.trusted);
    AC_CHECK(manifest.count == 2u);
    AC_CHECK(ac_manifest_match(
        &manifest,
        AC_MANIFEST_MODULE,
        L"C:\\game",
        L"C:\\game\\test.dll",
        123u,
        zero_digest) == AC_MANIFEST_AUTHORIZED);
    AC_CHECK(ac_manifest_match(
        &manifest,
        AC_MANIFEST_MODULE,
        L"C:\\game",
        L"C:\\game\\test.dll",
        123u,
        other_digest) == AC_MANIFEST_HASH_MISMATCH);
    AC_CHECK(ac_manifest_match(
        &manifest,
        AC_MANIFEST_MODULE,
        L"C:\\game",
        L"C:\\game\\missing.dll",
        123u,
        zero_digest) == AC_MANIFEST_NOT_LISTED);
    ac_manifest_free(&manifest);
    (void)_wremove(path);
}

static void test_manifest_rejects_wrong_pin(void)
{
    AcManifest manifest;
    wchar_t path[MAX_PATH];
    wchar_t pin[AC_SHA256_HEX_SIZE];

    ac_manifest_init(&manifest);
    AC_CHECK(ac_test_create_manifest(path, pin));
    pin[0] = pin[0] == L'0' ? L'1' : L'0';
    AC_CHECK(!ac_manifest_load_pinned(&manifest, path, pin));
    AC_CHECK(!manifest.trusted);
    AC_CHECK(manifest.count == 0u);
    ac_manifest_free(&manifest);
    (void)_wremove(path);
}

static void test_manifest_rejects_duplicate_entry(void)
{
    static const char content[] =
        "ac-manifest-v1\n"
        "module 0000000000000000000000000000000000000000000000000000000000000000 test.dll\n"
        "module ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff TEST.DLL\n";
    AcManifest manifest;
    wchar_t path[MAX_PATH];
    wchar_t pin[AC_SHA256_HEX_SIZE];
    char digest[AC_SHA256_HEX_SIZE];
    uint64_t size = 0;

    ac_manifest_init(&manifest);
    AC_CHECK(ac_temp_log_path(path, MAX_PATH, L"ac-manifest-duplicate"));
    AC_CHECK(ac_test_write_text_file(path, content));
    AC_CHECK(ac_hash_file(path, digest, &size));
    ac_test_ascii_pin_to_wide(digest, pin);
    AC_CHECK(!ac_manifest_load_pinned(&manifest, path, pin));
    AC_CHECK(!manifest.trusted);
    ac_manifest_free(&manifest);
    (void)_wremove(path);
}

/* Signed with tools/manifest_tool.py using the deterministic seed 00..1f. */
static const char g_signed_manifest_key[] =
    "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8";
static const char g_signed_manifest[] =
    "ac-manifest-v2\n"
    "application test-app\n"
    "build-id cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdc"
    "dcdcdcd\n"
    "sequence 5\n"
    "not-before 1700000000\n"
    "not-after 1900000000\n"
    "module 00000000000000000000000000000000000000000000000000000000000"
    "00000 test.dll\n"
    "driver fffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
    "fffff test.sys\n"
    "signature ed25519 56475aa75463474c 825efdbb90d9c3d5c0031ffdcf022ba"
    "cd0efe9039a402dd3264f97a68c436db17b4d308af2e0aa570f89c76533cb69f55"
    "190c8a84a1e73f463a33601b48afb05\n";
/* Valid signature, but the entries collide under Windows case folding. */
static const char g_signed_manifest_case_duplicate[] =
    "ac-manifest-v2\n"
    "application test-app\n"
    "build-id cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdc"
    "dcdcdcd\n"
    "sequence 5\n"
    "not-before 1700000000\n"
    "not-after 1900000000\n"
    "module 00000000000000000000000000000000000000000000000000000000000"
    "00000 test.dll\n"
    "module fffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
    "fffff TEST.DLL\n"
    "signature ed25519 56475aa75463474c a37c84d99d5af27b7c7d981c2beecfa"
    "2011b0113608d7ac3e4222b0bf9857205a3ca5570bb8082b70823da09751bebf2f"
    "cdc27b0cbc5e953e01a06a77bf89c03\n";

static void ac_test_signed_trust(
    AcManifestTrust *trust,
    uint8_t key[1][AC_ED25519_PUBLIC_KEY_SIZE])
{
    size_t index;

    for (index = 0; index < AC_ED25519_PUBLIC_KEY_SIZE; ++index) {
        unsigned int value = 0;
        (void)sscanf(g_signed_manifest_key + index * 2u, "%2x", &value);
        key[0][index] = (uint8_t)value;
    }
    memset(trust, 0, sizeof(*trust));
    trust->public_keys = (const uint8_t (*)[AC_ED25519_PUBLIC_KEY_SIZE])key;
    trust->public_key_count = 1u;
    trust->minimum_sequence = 5u;
    trust->now_unix = 1800000000u;
}

static void test_manifest_signed_load_and_match(void)
{
    AcManifest manifest;
    AcManifestTrust trust;
    uint8_t key[1][AC_ED25519_PUBLIC_KEY_SIZE];
    wchar_t path[MAX_PATH];
    wchar_t pin[AC_SHA256_HEX_SIZE];
    char digest[AC_SHA256_HEX_SIZE];
    uint8_t zero_digest[AC_SHA256_DIGEST_SIZE];
    uint64_t size = 0;

    ac_manifest_init(&manifest);
    memset(zero_digest, 0, sizeof(zero_digest));
    ac_test_signed_trust(&trust, key);
    AC_CHECK(ac_temp_log_path(path, MAX_PATH, L"ac-manifest-signed"));
    AC_CHECK(ac_test_write_text_file(path, g_signed_manifest));
    AC_CHECK(ac_hash_file(path, digest, &size));
    ac_test_ascii_pin_to_wide(digest, pin);

    AC_CHECK(ac_manifest_load_signed(&manifest, path, &trust));
    AC_CHECK(manifest.trusted && manifest.signed_envelope);
    AC_CHECK(manifest.count == 2u);
    AC_CHECK(manifest.envelope.sequence == 5u);
    AC_CHECK(strcmp(manifest.envelope.application, "test-app") == 0);
    AC_CHECK(strcmp(manifest.envelope.key_id, "56475aa75463474c") == 0);
    AC_CHECK(strcmp(manifest.file_sha256, digest) == 0);
    AC_CHECK(ac_manifest_match(
        &manifest,
        AC_MANIFEST_MODULE,
        L"C:\\game",
        L"C:\\game\\TEST.dll",
        123u,
        zero_digest) == AC_MANIFEST_AUTHORIZED);

    /* The optional control-plane pin is enforced in addition to the signature. */
    trust.expected_sha256 = pin;
    AC_CHECK(ac_manifest_load_signed(&manifest, path, &trust));
    pin[0] = pin[0] == L'0' ? L'1' : L'0';
    AC_CHECK(!ac_manifest_load_signed(&manifest, path, &trust));
    AC_CHECK(!manifest.trusted && manifest.count == 0u);
    AC_CHECK(strcmp(manifest.rejection_reason, "hash_pin_mismatch") == 0);
    ac_manifest_free(&manifest);
    (void)_wremove(path);
}

static void test_manifest_signed_rejections(void)
{
    AcManifest manifest;
    AcManifestTrust trust;
    uint8_t key[1][AC_ED25519_PUBLIC_KEY_SIZE];
    wchar_t path[MAX_PATH];

    ac_manifest_init(&manifest);
    ac_test_signed_trust(&trust, key);
    AC_CHECK(ac_temp_log_path(path, MAX_PATH, L"ac-manifest-signed-reject"));
    AC_CHECK(ac_test_write_text_file(path, g_signed_manifest));

    trust.now_unix = 1900000000u;
    AC_CHECK(!ac_manifest_load_signed(&manifest, path, &trust));
    AC_CHECK(strcmp(manifest.rejection_reason, "expired") == 0);
    trust.now_unix = 1800000000u;

    trust.minimum_sequence = 6u;
    AC_CHECK(!ac_manifest_load_signed(&manifest, path, &trust));
    AC_CHECK(strcmp(manifest.rejection_reason, "rollback") == 0);
    trust.minimum_sequence = 5u;

    key[0][0] = (uint8_t)(key[0][0] ^ 0x01u);
    AC_CHECK(!ac_manifest_load_signed(&manifest, path, &trust));
    AC_CHECK(strcmp(manifest.rejection_reason, "unknown_key") == 0);
    key[0][0] = (uint8_t)(key[0][0] ^ 0x01u);

    /* A v1 document is not accepted when signature trust is configured. */
    AC_CHECK(ac_test_write_text_file(
        path,
        "ac-manifest-v1\n"
        "module 0000000000000000000000000000000000000000000000000000000000000000 test.dll\n"));
    AC_CHECK(!ac_manifest_load_signed(&manifest, path, &trust));
    AC_CHECK(strcmp(manifest.rejection_reason, "malformed") == 0);

    AC_CHECK(ac_test_write_text_file(path, g_signed_manifest_case_duplicate));
    AC_CHECK(!ac_manifest_load_signed(&manifest, path, &trust));
    AC_CHECK(strcmp(manifest.rejection_reason, "entry_rejected") == 0);
    AC_CHECK(!manifest.trusted && manifest.count == 0u);
    ac_manifest_free(&manifest);
    (void)_wremove(path);
}

static void test_integrity_reports_manifest_violation(void)
{
    AcIntegrityFixture fixture;
    AcManifest manifest;
    AcScanStats stats;
    wchar_t manifest_path[MAX_PATH];
    wchar_t pin[AC_SHA256_HEX_SIZE];
    const wchar_t *base_name;
    char base_name_utf8[MAX_PATH * 3];
    char content[MAX_PATH * 3 + 160];
    char digest[AC_SHA256_HEX_SIZE];
    uint64_t size = 0;

    ac_manifest_init(&manifest);
    if (!ac_test_integrity_setup(&fixture, L"ac-manifest-integrity")) {
        AC_CHECK(false);
        ac_test_integrity_teardown(&fixture);
        return;
    }
    base_name = wcsrchr(fixture.target.image_path, L'\\');
    base_name = base_name != NULL ? base_name + 1u : fixture.target.image_path;
    AC_CHECK(ac_wide_to_utf8(
        base_name,
        base_name_utf8,
        sizeof(base_name_utf8)));
    (void)snprintf(
        content,
        sizeof(content),
        "ac-manifest-v1\n"
        "module 0000000000000000000000000000000000000000000000000000000000000000 %s\n",
        base_name_utf8);
    AC_CHECK(ac_temp_log_path(
        manifest_path,
        MAX_PATH,
        L"ac-manifest-integrity-policy"));
    AC_CHECK(ac_test_write_text_file(manifest_path, content));
    AC_CHECK(ac_hash_file(manifest_path, digest, &size));
    ac_test_ascii_pin_to_wide(digest, pin);
    AC_CHECK(ac_manifest_load_pinned(&manifest, manifest_path, pin));
    fixture.context->policy.manifest = &manifest;

    memset(&stats, 0, sizeof(stats));
    AC_CHECK(ac_scan_process(fixture.context, &fixture.target, 1u, &stats));
    AC_CHECK(ac_test_log_contains(
        fixture.log_path,
        "\"event\":\"module_manifest_violation\""));
    AC_CHECK(ac_test_log_contains(
        fixture.log_path,
        "\"reason\":\"manifest_hash_mismatch\""));

    ac_manifest_free(&manifest);
    (void)_wremove(manifest_path);
    ac_test_integrity_teardown(&fixture);
}

/* Signed with tools/manifest_tool.py (seed 00..1f); tests/test_manifest_tool.py
   checks the same signature. */
static const char g_signed_manifest_attributes[] =
    "ac-manifest-v2\n"
    "application test-app\n"
    "build-id cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdc"
    "dcdcdcd\n"
    "sequence 5\n"
    "not-before 1700000000\n"
    "not-after 1900000000\n"
    "module 00000000000000000000000000000000000000000000000000000000000"
    "00000 test.dll size=100 path=bin/test.dll\n"
    "driver fffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
    "fffff test.sys size=4096\n"
    "signature ed25519 56475aa75463474c 295afa0762bf23b3e5eac06d1901a29"
    "e07fc802fbd33b7d9bba82973ef0b0423e77ab822376747a3f0fc3ed970eff840"
    "8b57ac4ed2ed2723f4ad44aba056b707\n";

static void test_manifest_size_and_path_constraints(void)
{
    static const char ff_hex[] =
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
    const wchar_t *root = L"C:\\Game";
    const wchar_t *module_path = L"C:\\Game\\bin\\test.dll";
    AcManifest manifest;
    AcManifestTrust trust;
    uint8_t key[1][AC_ED25519_PUBLIC_KEY_SIZE];
    uint8_t zero_digest[AC_SHA256_DIGEST_SIZE];
    uint8_t ff_digest[AC_SHA256_DIGEST_SIZE];
    wchar_t path[MAX_PATH];
    char constraint[AC_MANIFEST_CONSTRAINT_JSON_SIZE];
    const AcManifestEntry *entry;

    ac_manifest_init(&manifest);
    memset(zero_digest, 0, sizeof(zero_digest));
    memset(ff_digest, 0xff, sizeof(ff_digest));
    ac_test_signed_trust(&trust, key);
    AC_CHECK(ac_temp_log_path(path, MAX_PATH, L"ac-manifest-attributes"));
    AC_CHECK(ac_test_write_text_file(path, g_signed_manifest_attributes));
    AC_CHECK(ac_manifest_load_signed(&manifest, path, &trust));
    AC_CHECK(manifest.trusted && manifest.count == 2u);

    entry = ac_manifest_lookup(&manifest, AC_MANIFEST_MODULE, L"D:\\x\\TEST.DLL");
    AC_CHECK(entry != NULL);
    if (entry != NULL) {
        AC_CHECK(entry->has_size && entry->size == 100u);
        AC_CHECK(wcscmp(entry->relative_path, L"bin\\test.dll") == 0);
    }
    entry = ac_manifest_lookup(&manifest, AC_MANIFEST_DRIVER, L"test.sys");
    AC_CHECK(entry != NULL);
    if (entry != NULL) {
        AC_CHECK(entry->has_size && entry->size == 4096u);
        AC_CHECK(entry->relative_path[0] == L'\0');
    }

    /* The size is decided from metadata, before any digest exists. */
    AC_CHECK(ac_manifest_match_size(
        &manifest, AC_MANIFEST_MODULE, module_path, 100u) == AC_MANIFEST_AUTHORIZED);
    AC_CHECK(ac_manifest_match_size(
        &manifest, AC_MANIFEST_MODULE, module_path, 101u) == AC_MANIFEST_SIZE_MISMATCH);
    AC_CHECK(ac_manifest_match_size(
        &manifest, AC_MANIFEST_MODULE, L"C:\\Game\\other.dll", 1u) == AC_MANIFEST_NOT_LISTED);

    AC_CHECK(ac_manifest_match(
        &manifest, AC_MANIFEST_MODULE, root, module_path, 100u, zero_digest) ==
        AC_MANIFEST_AUTHORIZED);
    AC_CHECK(ac_manifest_match(
        &manifest, AC_MANIFEST_MODULE, L"c:\\game\\", L"C:\\GAME\\Bin\\Test.dll", 100u,
        zero_digest) == AC_MANIFEST_AUTHORIZED);
    AC_CHECK(ac_manifest_match(
        &manifest, AC_MANIFEST_MODULE, L"C:\\", L"C:\\bin\\test.dll", 100u, zero_digest) ==
        AC_MANIFEST_AUTHORIZED);

    /* Order: size, then digest, then location. */
    AC_CHECK(ac_manifest_match(
        &manifest, AC_MANIFEST_MODULE, root, L"C:\\Elsewhere\\test.dll", 99u, ff_digest) ==
        AC_MANIFEST_SIZE_MISMATCH);
    AC_CHECK(ac_manifest_match(
        &manifest, AC_MANIFEST_MODULE, root, L"C:\\Elsewhere\\test.dll", 100u, ff_digest) ==
        AC_MANIFEST_HASH_MISMATCH);

    /* An authentic file outside its declared location. */
    AC_CHECK(ac_manifest_match(
        &manifest, AC_MANIFEST_MODULE, root, L"C:\\Game\\test.dll", 100u, zero_digest) ==
        AC_MANIFEST_PATH_MISMATCH);
    AC_CHECK(ac_manifest_match(
        &manifest, AC_MANIFEST_MODULE, root, L"C:\\Game2\\bin\\test.dll", 100u, zero_digest) ==
        AC_MANIFEST_PATH_MISMATCH);
    AC_CHECK(ac_manifest_match(
        &manifest, AC_MANIFEST_MODULE, root, L"C:\\Game\\x\\bin\\test.dll", 100u,
        zero_digest) == AC_MANIFEST_PATH_MISMATCH);
    AC_CHECK(ac_manifest_match(
        &manifest, AC_MANIFEST_MODULE, root, L"C:\\Temp\\bin\\test.dll", 100u, zero_digest) ==
        AC_MANIFEST_PATH_MISMATCH);
    AC_CHECK(ac_manifest_match(
        &manifest, AC_MANIFEST_MODULE, NULL, module_path, 100u, zero_digest) ==
        AC_MANIFEST_PATH_MISMATCH);

    /* Without path= an entry is not bound to a directory. */
    AC_CHECK(ac_manifest_match_hex(
        &manifest, AC_MANIFEST_DRIVER, NULL, L"C:\\Windows\\System32\\drivers\\test.sys",
        4096u, ff_hex) == AC_MANIFEST_AUTHORIZED);
    AC_CHECK(ac_manifest_match_hex(
        &manifest, AC_MANIFEST_DRIVER, root, L"C:\\Windows\\System32\\drivers\\test.sys",
        4095u, ff_hex) == AC_MANIFEST_SIZE_MISMATCH);

    AC_CHECK(strcmp(
        ac_manifest_match_reason(AC_MANIFEST_SIZE_MISMATCH, AC_MANIFEST_MODULE),
        "manifest_size_mismatch") == 0);
    AC_CHECK(strcmp(
        ac_manifest_match_reason(AC_MANIFEST_PATH_MISMATCH, AC_MANIFEST_MODULE),
        "manifest_path_mismatch") == 0);
    AC_CHECK(strcmp(
        ac_manifest_match_reason(AC_MANIFEST_NOT_LISTED, AC_MANIFEST_DRIVER),
        "driver_not_in_manifest") == 0);
    AC_CHECK(ac_manifest_violation_severity(AC_MANIFEST_SIZE_MISMATCH) == AC_SEVERITY_HIGH);
    AC_CHECK(ac_manifest_violation_severity(AC_MANIFEST_PATH_MISMATCH) == AC_SEVERITY_MEDIUM);

    entry = ac_manifest_lookup(&manifest, AC_MANIFEST_MODULE, module_path);
    ac_manifest_constraint_json(entry, AC_MANIFEST_SIZE_MISMATCH, constraint, sizeof(constraint));
    AC_CHECK(strcmp(constraint, "\"expected_size\":100,") == 0);
    ac_manifest_constraint_json(entry, AC_MANIFEST_PATH_MISMATCH, constraint, sizeof(constraint));
    AC_CHECK(strcmp(constraint, "\"expected_path\":\"bin/test.dll\",") == 0);
    ac_manifest_constraint_json(entry, AC_MANIFEST_HASH_MISMATCH, constraint, sizeof(constraint));
    AC_CHECK(constraint[0] == '\0');

    ac_manifest_free(&manifest);
    (void)_wremove(path);
}

/* A trusted one-entry manifest for the module at `image_path`. */
static bool ac_test_manifest_for_image(
    AcManifest *manifest,
    const wchar_t *image_path,
    uint64_t size_delta,
    const wchar_t *relative_path)
{
    const wchar_t *base_name = wcsrchr(image_path, L'\\');
    char digest_hex[AC_SHA256_HEX_SIZE];
    uint64_t size = 0;
    AcManifestEntry *entry;
    size_t index;

    ac_manifest_init(manifest);
    base_name = base_name != NULL ? base_name + 1u : image_path;
    if (!ac_hash_file(image_path, digest_hex, &size)) {
        return false;
    }
    entry = (AcManifestEntry *)calloc(1u, sizeof(*entry));
    if (entry == NULL) {
        return false;
    }
    entry->kind = AC_MANIFEST_MODULE;
    entry->has_size = true;
    entry->size = size + size_delta;
    for (index = 0; index < AC_SHA256_DIGEST_SIZE; ++index) {
        unsigned int value = 0;
        (void)sscanf(digest_hex + index * 2u, "%2x", &value);
        entry->sha256[index] = (uint8_t)value;
    }
    (void)wcsncpy_s(
        entry->file_name,
        sizeof(entry->file_name) / sizeof(entry->file_name[0]),
        base_name,
        _TRUNCATE);
    if (relative_path != NULL) {
        (void)swprintf_s(
            entry->relative_path,
            sizeof(entry->relative_path) / sizeof(entry->relative_path[0]),
            L"%ls%ls",
            relative_path,
            base_name);
    }
    manifest->entries = entry;
    manifest->count = 1u;
    manifest->capacity = 1u;
    memset(manifest->file_sha256, 'a', AC_SHA256_HEX_SIZE - 1u);
    manifest->trusted = true;
    return true;
}

static void test_integrity_reports_manifest_size_and_path(void)
{
    AcIntegrityFixture fixture;
    AcManifest manifest;
    AcScanStats stats;

    /* Size mismatch: decided from metadata. The integrity baseline is capped
       below the file size, so the file is never read, yet it is reported. */
    ac_manifest_init(&manifest);
    if (!ac_test_integrity_setup(&fixture, L"ac-manifest-size")) {
        AC_CHECK(false);
        ac_test_integrity_teardown(&fixture);
        return;
    }
    AC_CHECK(ac_test_manifest_for_image(&manifest, fixture.target.image_path, 1u, NULL));
    fixture.context->policy.manifest = &manifest;
    fixture.context->policy.integrity_max_file_bytes = 512u;
    memset(&stats, 0, sizeof(stats));
    AC_CHECK(ac_scan_process(fixture.context, &fixture.target, 1u, &stats));
    AC_CHECK(ac_test_log_contains_both(
        fixture.log_path,
        "\"event\":\"module_manifest_violation\"",
        "\"reason\":\"manifest_size_mismatch\""));
    AC_CHECK(ac_test_log_contains_both(
        fixture.log_path,
        "\"reason\":\"manifest_size_mismatch\"",
        "\"file_sha256\":null"));
    AC_CHECK(ac_test_log_contains_both(
        fixture.log_path,
        "\"reason\":\"manifest_size_mismatch\"",
        "\"expected_size\":"));
    AC_CHECK(ac_test_log_contains(
        fixture.log_path,
        "\"reason\":\"file_unreadable_or_too_large\""));
    ac_manifest_free(&manifest);
    ac_test_integrity_teardown(&fixture);

    /* Path mismatch: the right bytes, loaded from an unexpected directory. */
    if (!ac_test_integrity_setup(&fixture, L"ac-manifest-path")) {
        AC_CHECK(false);
        ac_test_integrity_teardown(&fixture);
        return;
    }
    AC_CHECK(ac_test_manifest_for_image(
        &manifest, fixture.target.image_path, 0u, L"elsewhere\\"));
    fixture.context->policy.manifest = &manifest;
    memset(&stats, 0, sizeof(stats));
    AC_CHECK(ac_scan_process(fixture.context, &fixture.target, 1u, &stats));
    AC_CHECK(ac_test_log_contains_both(
        fixture.log_path,
        "\"severity\":\"medium\",\"event\":\"module_manifest_violation\"",
        "\"reason\":\"manifest_path_mismatch\""));
    AC_CHECK(ac_test_log_contains_both(
        fixture.log_path,
        "\"reason\":\"manifest_path_mismatch\"",
        "\"expected_path\":\"elsewhere/"));
    AC_CHECK(!ac_test_log_contains(fixture.log_path, "manifest_size_mismatch"));
    AC_CHECK(!ac_test_log_contains(fixture.log_path, "manifest_hash_mismatch"));
    ac_manifest_free(&manifest);
    ac_test_integrity_teardown(&fixture);

    /* The declared location, size, and digest all match: no violation for
       the image (other loaded modules are simply not listed). */
    if (!ac_test_integrity_setup(&fixture, L"ac-manifest-authorized")) {
        AC_CHECK(false);
        ac_test_integrity_teardown(&fixture);
        return;
    }
    AC_CHECK(ac_test_manifest_for_image(&manifest, fixture.target.image_path, 0u, L""));
    fixture.context->policy.manifest = &manifest;
    memset(&stats, 0, sizeof(stats));
    AC_CHECK(ac_scan_process(fixture.context, &fixture.target, 1u, &stats));
    AC_CHECK(ac_test_log_contains(fixture.log_path, "\"reason\":\"module_not_in_manifest\""));
    AC_CHECK(!ac_test_log_contains(fixture.log_path, "manifest_path_mismatch"));
    AC_CHECK(!ac_test_log_contains(fixture.log_path, "manifest_size_mismatch"));
    AC_CHECK(!ac_test_log_contains(fixture.log_path, "manifest_hash_mismatch"));
    ac_manifest_free(&manifest);
    ac_test_integrity_teardown(&fixture);
}

/* Signed with tools/manifest_tool.py (seed 00..1f); tests/test_manifest_tool.py
   checks the same signature. */
static const char g_signed_manifest_publishers[] =
    "ac-manifest-v2\n"
    "application test-app\n"
    "build-id cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdc"
    "dcdcdcd\n"
    "sequence 6\n"
    "not-before 1700000000\n"
    "not-after 1900000000\n"
    "module 00000000000000000000000000000000000000000000000000000000000"
    "00000 test.dll\n"
    "publisher sha256:5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"
    "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a vendor_*.dll\n"
    "publisher subject:Acme%20Software%20Ltd. acme?.dll\n"
    "signature ed25519 56475aa75463474c 3eeae237fd99ba43e47836f041e65c7"
    "3651db0f8fd21b4be5d2ac726c63aae080c7921002a609893da4b9b18db8a530f"
    "85d47fe8b964f29c084db3ecb6cba802\n";

static void ac_test_authenticode_signer(
    AcAuthenticodeResult *result,
    uint8_t thumbprint_byte,
    const char *subject)
{
    memset(result, 0, sizeof(*result));
    result->state = AC_AUTHENTICODE_VERIFIED;
    memset(result->signer.certificate_sha256, thumbprint_byte, AC_SHA256_DIGEST_SIZE);
    (void)snprintf(result->signer.subject, sizeof(result->signer.subject), "%s", subject);
}

static void test_manifest_publisher_entries(void)
{
    AcManifest manifest;
    AcManifestTrust trust;
    uint8_t key[1][AC_ED25519_PUBLIC_KEY_SIZE];
    uint8_t zero_digest[AC_SHA256_DIGEST_SIZE];
    wchar_t path[MAX_PATH];
    char json[AC_MANIFEST_PUBLISHER_JSON_SIZE];
    AcAuthenticodeResult result;

    ac_manifest_init(&manifest);
    memset(zero_digest, 0, sizeof(zero_digest));
    ac_test_signed_trust(&trust, key);
    AC_CHECK(ac_temp_log_path(path, MAX_PATH, L"ac-manifest-publishers"));
    AC_CHECK(ac_test_write_text_file(path, g_signed_manifest_publishers));
    AC_CHECK(ac_manifest_load_signed(&manifest, path, &trust));
    AC_CHECK(manifest.trusted && manifest.count == 1u && manifest.publisher_count == 2u);

    /* Module entries keep their meaning; a module entry wins over a pattern. */
    AC_CHECK(ac_manifest_match(
        &manifest, AC_MANIFEST_MODULE, NULL, L"C:\\Game\\test.dll", 1u, zero_digest) ==
        AC_MANIFEST_AUTHORIZED);
    AC_CHECK(!ac_manifest_publisher_applies(&manifest, AC_MANIFEST_MODULE, L"C:\\Game\\test.dll"));
    AC_CHECK(ac_manifest_publisher_applies(
        &manifest, AC_MANIFEST_MODULE, L"C:\\Game\\bin\\VENDOR_audio.dll"));
    AC_CHECK(ac_manifest_publisher_applies(&manifest, AC_MANIFEST_MODULE, L"C:\\Game\\acme1.dll"));
    AC_CHECK(!ac_manifest_publisher_applies(&manifest, AC_MANIFEST_MODULE, L"C:\\Game\\acme.dll"));
    AC_CHECK(!ac_manifest_publisher_applies(&manifest, AC_MANIFEST_MODULE, L"C:\\Game\\other.dll"));
    /* Publisher entries apply to modules only. */
    AC_CHECK(!ac_manifest_publisher_applies(
        &manifest, AC_MANIFEST_DRIVER, L"C:\\Game\\vendor_audio.dll"));

    /* Signed by the listed certificate, or by the listed subject. */
    ac_test_authenticode_signer(&result, 0x5au, "Someone Else");
    AC_CHECK(ac_manifest_match_publisher(&manifest, L"C:\\Game\\vendor_audio.dll", &result) ==
             AC_MANIFEST_AUTHORIZED);
    ac_test_authenticode_signer(&result, 0x11u, "Acme Software Ltd.");
    AC_CHECK(ac_manifest_match_publisher(&manifest, L"C:\\Game\\acme1.dll", &result) ==
             AC_MANIFEST_AUTHORIZED);

    /* A rule authorizes only the modules its own pattern covers. */
    AC_CHECK(ac_manifest_match_publisher(&manifest, L"C:\\Game\\vendor_audio.dll", &result) ==
             AC_MANIFEST_PUBLISHER_MISMATCH);
    ac_test_authenticode_signer(&result, 0x5au, "Someone Else");
    AC_CHECK(ac_manifest_match_publisher(&manifest, L"C:\\Game\\acme1.dll", &result) ==
             AC_MANIFEST_PUBLISHER_MISMATCH);
    AC_CHECK(ac_manifest_match_publisher(&manifest, L"C:\\Game\\other.dll", &result) ==
             AC_MANIFEST_NOT_LISTED);

    /* Not verified: the signer fields are ignored. */
    result.state = AC_AUTHENTICODE_UNSIGNED;
    AC_CHECK(ac_manifest_match_publisher(&manifest, L"C:\\Game\\vendor_audio.dll", &result) ==
             AC_MANIFEST_UNSIGNED);
    result.state = AC_AUTHENTICODE_INVALID;
    AC_CHECK(ac_manifest_match_publisher(&manifest, L"C:\\Game\\vendor_audio.dll", &result) ==
             AC_MANIFEST_SIGNATURE_INVALID);
    result.state = AC_AUTHENTICODE_UNVERIFIED;
    result.status = 0x80070005u;
    AC_CHECK(ac_manifest_match_publisher(&manifest, L"C:\\Game\\vendor_audio.dll", &result) ==
             AC_MANIFEST_SIGNATURE_UNVERIFIED);
    AC_CHECK(ac_manifest_match_publisher(&manifest, L"C:\\Game\\vendor_audio.dll", NULL) ==
             AC_MANIFEST_NOT_LISTED);

    AC_CHECK(strcmp(
        ac_manifest_match_reason(AC_MANIFEST_PUBLISHER_MISMATCH, AC_MANIFEST_MODULE),
        "manifest_publisher_mismatch") == 0);
    AC_CHECK(strcmp(
        ac_manifest_match_reason(AC_MANIFEST_UNSIGNED, AC_MANIFEST_MODULE),
        "manifest_publisher_unsigned") == 0);
    AC_CHECK(strcmp(
        ac_manifest_match_reason(AC_MANIFEST_SIGNATURE_INVALID, AC_MANIFEST_MODULE),
        "manifest_signature_invalid") == 0);
    AC_CHECK(strcmp(
        ac_manifest_match_reason(AC_MANIFEST_SIGNATURE_UNVERIFIED, AC_MANIFEST_MODULE),
        "manifest_signature_unverified") == 0);
    AC_CHECK(ac_manifest_violation_severity(AC_MANIFEST_PUBLISHER_MISMATCH) == AC_SEVERITY_HIGH);
    AC_CHECK(ac_manifest_violation_severity(AC_MANIFEST_UNSIGNED) == AC_SEVERITY_HIGH);
    AC_CHECK(ac_manifest_violation_severity(AC_MANIFEST_SIGNATURE_INVALID) == AC_SEVERITY_HIGH);
    AC_CHECK(ac_manifest_violation_severity(AC_MANIFEST_SIGNATURE_UNVERIFIED) ==
             AC_SEVERITY_MEDIUM);

    ac_manifest_publisher_json(&result, json, sizeof(json));
    AC_CHECK(strcmp(
        json,
        "\"signer_sha256\":null,\"signer_subject\":null,"
        "\"authenticode_status\":\"0x80070005\",\"signature_source\":null,") == 0);
    ac_test_authenticode_signer(&result, 0xabu, "Acme \"Quoted\"");
    result.source = AC_AUTHENTICODE_SOURCE_EMBEDDED;
    ac_manifest_publisher_json(&result, json, sizeof(json));
    AC_CHECK(strcmp(
        json,
        "\"signer_sha256\":\"abababababababababababababababababababababababababababababababab\","
        "\"signer_subject\":\"Acme \\\"Quoted\\\"\",\"authenticode_status\":\"0x00000000\","
        "\"signature_source\":\"embedded\",") == 0);
    /* A catalog signature reads the same; only the source differs. */
    ac_test_authenticode_signer(&result, 0xcdu, "");
    result.source = AC_AUTHENTICODE_SOURCE_CATALOG;
    AC_CHECK(ac_manifest_match_publisher(&manifest, L"C:\\Game\\acme1.dll", &result) ==
             AC_MANIFEST_PUBLISHER_MISMATCH);
    ac_manifest_publisher_json(&result, json, sizeof(json));
    AC_CHECK(strcmp(
        json,
        "\"signer_sha256\":\"cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\","
        "\"signer_subject\":null,\"authenticode_status\":\"0x00000000\","
        "\"signature_source\":\"catalog\",") == 0);
    ac_test_authenticode_signer(&result, 0x5au, "Microsoft Windows");
    result.source = AC_AUTHENTICODE_SOURCE_CATALOG;
    AC_CHECK(ac_manifest_match_publisher(&manifest, L"C:\\Game\\vendor_audio.dll", &result) ==
             AC_MANIFEST_AUTHORIZED);

    ac_manifest_free(&manifest);
    AC_CHECK(manifest.publishers == NULL && manifest.publisher_count == 0u);
    (void)_wremove(path);
}

/* The file identity of `path`, as the integrity baseline records it. */
static bool ac_test_authenticode_key(const wchar_t *path, AcAuthenticodeFileKey *key)
{
    BY_HANDLE_FILE_INFORMATION information;
    HANDLE file;
    bool queried;

    memset(key, 0, sizeof(*key));
    file = CreateFileW(
        path, FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        return false;
    }
    memset(&information, 0, sizeof(information));
    queried = GetFileInformationByHandle(file, &information) != FALSE;
    CloseHandle(file);
    if (!queried) {
        return false;
    }
    key->size = ((uint64_t)information.nFileSizeHigh << 32) | information.nFileSizeLow;
    key->write_time = ((uint64_t)information.ftLastWriteTime.dwHighDateTime << 32) |
                      information.ftLastWriteTime.dwLowDateTime;
    key->file_index = ((uint64_t)information.nFileIndexHigh << 32) |
                      information.nFileIndexLow;
    key->volume_serial = information.dwVolumeSerialNumber;
    return true;
}

static void test_authenticode_unsigned_module(void)
{
    AcIntegrityFixture fixture;
    AcManifest manifest;
    AcManifestEnvelopeEntry *rule;
    AcAuthenticodeResult result;
    AcAuthenticodeFileKey key;
    AcScanStats stats;
    const wchar_t *base_name;

    /* WinVerifyTrust results map to states; unknown failures are telemetry. */
    AC_CHECK(ac_authenticode_classify(0u) == AC_AUTHENTICODE_VERIFIED);
    AC_CHECK(ac_authenticode_classify((uint32_t)TRUST_E_NOSIGNATURE) == AC_AUTHENTICODE_UNSIGNED);
    AC_CHECK(ac_authenticode_classify((uint32_t)TRUST_E_BAD_DIGEST) == AC_AUTHENTICODE_INVALID);
    AC_CHECK(ac_authenticode_classify((uint32_t)CERT_E_UNTRUSTEDROOT) == AC_AUTHENTICODE_INVALID);
    AC_CHECK(ac_authenticode_classify((uint32_t)E_OUTOFMEMORY) == AC_AUTHENTICODE_UNVERIFIED);
    AC_CHECK(ac_authenticode_classify(0x80070002u) == AC_AUTHENTICODE_UNVERIFIED);

    ac_authenticode_cache_reset();
    ac_authenticode_verify(L"C:\\definitely\\missing\\module.dll", NULL, &result);
    AC_CHECK(result.state == AC_AUTHENTICODE_UNVERIFIED && result.status != 0u);
    ac_authenticode_verify(NULL, NULL, &result);
    AC_CHECK(result.state == AC_AUTHENTICODE_UNVERIFIED);

    if (!ac_test_integrity_setup(&fixture, L"ac-manifest-publisher")) {
        AC_CHECK(false);
        ac_test_integrity_teardown(&fixture);
        return;
    }

    /* The test executable carries no embedded signature and no catalog
       lists it, so it stays unsigned after the catalog lookup. */
    AC_CHECK(ac_test_authenticode_key(fixture.target.image_path, &key));
    ac_authenticode_verify(fixture.target.image_path, &key, &result);
    AC_CHECK(result.state == AC_AUTHENTICODE_UNSIGNED && !result.from_cache);
    AC_CHECK(result.status == (uint32_t)TRUST_E_NOSIGNATURE);
    AC_CHECK(result.source == AC_AUTHENTICODE_SOURCE_NONE);
    ac_authenticode_verify(fixture.target.image_path, &key, &result);
    AC_CHECK(result.state == AC_AUTHENTICODE_UNSIGNED && result.from_cache);
    AC_CHECK(result.source == AC_AUTHENTICODE_SOURCE_NONE);

    /* A key for another file version is refused, not cached. */
    ac_authenticode_cache_reset();
    key.size += 1u;
    ac_authenticode_verify(fixture.target.image_path, &key, &result);
    AC_CHECK(result.state == AC_AUTHENTICODE_UNVERIFIED && !result.from_cache);
    ac_authenticode_verify(fixture.target.image_path, &key, &result);
    AC_CHECK(!result.from_cache);

    /* A publisher rule that covers the executable reports it as unsigned. */
    ac_authenticode_cache_reset();
    ac_manifest_init(&manifest);
    rule = (AcManifestEnvelopeEntry *)calloc(1u, sizeof(*rule));
    base_name = wcsrchr(fixture.target.image_path, L'\\');
    base_name = base_name != NULL ? base_name + 1u : fixture.target.image_path;
    AC_CHECK(rule != NULL);
    if (rule != NULL) {
        rule->kind = AC_MANIFEST_ENVELOPE_PUBLISHER;
        rule->signer_kind = AC_MANIFEST_SIGNER_SHA256;
        memset(rule->sha256, 0x5a, sizeof(rule->sha256));
        AC_CHECK(ac_wide_to_utf8(base_name, rule->file_name, sizeof(rule->file_name)));
        manifest.publishers = rule;
        manifest.publisher_count = 1u;
        manifest.publisher_capacity = 1u;
        memset(manifest.file_sha256, 'a', AC_SHA256_HEX_SIZE - 1u);
        manifest.trusted = true;
        fixture.context->policy.manifest = &manifest;
        memset(&stats, 0, sizeof(stats));
        AC_CHECK(ac_scan_process(fixture.context, &fixture.target, 1u, &stats));
        AC_CHECK(ac_test_log_contains_both(
            fixture.log_path,
            "\"severity\":\"high\",\"event\":\"module_manifest_violation\"",
            "\"reason\":\"manifest_publisher_unsigned\""));
        AC_CHECK(ac_test_log_contains_both(
            fixture.log_path,
            "\"reason\":\"manifest_publisher_unsigned\"",
            "\"signer_sha256\":null,\"signer_subject\":null,"
            "\"authenticode_status\":\"0x800b0100\",\"signature_source\":null,"));
        /* Other modules are matched by no rule and stay unlisted. */
        AC_CHECK(ac_test_log_contains(fixture.log_path, "\"reason\":\"module_not_in_manifest\""));
    }
    ac_manifest_free(&manifest);
    ac_test_integrity_teardown(&fixture);
    ac_authenticode_cache_reset();
}

/*
 * Scans this process with `rule` as the manifest's only entry, after
 * emptying the Authenticode cache so that the scan checks signatures itself.
 * The caller reads the fixture's log and tears the fixture down.
 */
static bool ac_test_scan_with_publisher_rule(
    AcIntegrityFixture *fixture,
    const wchar_t *stem,
    const AcManifestEnvelopeEntry *rule)
{
    AcManifest manifest;
    AcScanStats stats;
    bool scanned;

    if (!ac_test_integrity_setup(fixture, stem)) {
        return false;
    }
    ac_manifest_init(&manifest);
    manifest.publishers = (AcManifestEnvelopeEntry *)malloc(sizeof(*manifest.publishers));
    if (manifest.publishers == NULL) {
        return false;
    }
    manifest.publishers[0] = *rule;
    manifest.publisher_count = 1u;
    manifest.publisher_capacity = 1u;
    memset(manifest.file_sha256, 'a', AC_SHA256_HEX_SIZE - 1u);
    manifest.trusted = true;
    ac_authenticode_cache_reset();
    fixture->context->policy.manifest = &manifest;
    memset(&stats, 0, sizeof(stats));
    scanned = ac_scan_process(fixture->context, &fixture->target, 1u, &stats);
    fixture->context->policy.manifest = NULL;
    ac_manifest_free(&manifest);
    return scanned;
}

/* The integrity baseline of the loaded module whose file name is `name`. */
static const AcIntegrityBaseline *ac_test_find_baseline_by_name(
    const AcContext *context,
    const wchar_t *name)
{
    size_t index;

    for (index = 0; index < context->integrity.count; ++index) {
        const AcIntegrityBaseline *baseline = &context->integrity.items[index];
        const wchar_t *base = wcsrchr(baseline->path, L'\\');

        base = base != NULL ? base + 1u : baseline->path;
        if (_wcsicmp(base, name) == 0) {
            return baseline;
        }
    }
    return NULL;
}

/*
 * True when the PE image at `path` has no certificate table, so it carries
 * no embedded signature. Reads only the headers.
 */
static bool ac_test_pe_without_certificates(const wchar_t *path)
{
    uint8_t headers[4096];
    DWORD read = 0;
    uint32_t nt;
    uint32_t directories;
    uint32_t count_offset;
    uint32_t security_offset;
    uint16_t magic;
    uint32_t count;
    uint32_t size;
    HANDLE file;

    file = CreateFileW(
        path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        return false;
    }
    if (!ReadFile(file, headers, (DWORD)sizeof(headers), &read, NULL)) {
        read = 0;
    }
    CloseHandle(file);
    if (read < 0x40u || headers[0] != 'M' || headers[1] != 'Z') {
        return false;
    }
    memcpy(&nt, headers + 0x3cu, sizeof(nt));
    if (nt > read - 24u || memcmp(headers + nt, "PE\0\0", 4u) != 0) {
        return false;
    }
    memcpy(&magic, headers + nt + 24u, sizeof(magic));
    if (magic == 0x10bu) {
        count_offset = nt + 24u + 92u;
        directories = nt + 24u + 96u;
    } else if (magic == 0x20bu) {
        count_offset = nt + 24u + 108u;
        directories = nt + 24u + 112u;
    } else {
        return false;
    }
    security_offset = directories + 4u * 8u;
    if (security_offset + 8u > read) {
        return false;
    }
    memcpy(&count, headers + count_offset, sizeof(count));
    memcpy(&size, headers + security_offset + 4u, sizeof(size));
    return count > 4u && size == 0u;
}

/*
 * Looks for a catalog-signed DLL. First the system DLLs this executable
 * imports, then every DLL in the system directory that has no certificate
 * table. `*unsigned_seen` counts files without an embedded signature that did
 * not verify through a catalog. On success `path` and `result` describe the
 * file and `*loaded` tells whether it was already a module of this process.
 */
static bool ac_test_find_catalog_signed_dll(
    wchar_t path[MAX_PATH],
    AcAuthenticodeFileKey *key,
    AcAuthenticodeResult *result,
    bool *loaded,
    unsigned int *unsigned_seen)
{
    static const wchar_t *const imported[] = {
        L"kernel32.dll", L"advapi32.dll", L"user32.dll", L"crypt32.dll", L"wintrust.dll"
    };
    wchar_t directory[MAX_PATH];
    wchar_t pattern[MAX_PATH];
    WIN32_FIND_DATAW found;
    HANDLE search;
    unsigned int verified = 0;
    size_t index;
    UINT length;

    *unsigned_seen = 0;
    for (index = 0; index < sizeof(imported) / sizeof(imported[0]); ++index) {
        const HMODULE module = GetModuleHandleW(imported[index]);
        const DWORD written = module != NULL ? GetModuleFileNameW(module, path, MAX_PATH) : 0u;

        if (written == 0u || written >= MAX_PATH || !ac_test_authenticode_key(path, key)) {
            continue;
        }
        ac_authenticode_verify(path, key, result);
        printf(
            "%ls: state %d, source %d, status 0x%08lx\n",
            path,
            (int)result->state,
            (int)result->source,
            (unsigned long)result->status);
        if (result->source == AC_AUTHENTICODE_SOURCE_CATALOG &&
            result->state == AC_AUTHENTICODE_VERIFIED) {
            *loaded = true;
            return true;
        }
        if (result->source != AC_AUTHENTICODE_SOURCE_EMBEDDED) {
            ++*unsigned_seen;
        }
    }

    length = GetSystemDirectoryW(directory, MAX_PATH);
    if (length == 0u || length >= MAX_PATH ||
        swprintf(pattern, MAX_PATH, L"%ls\\*.dll", directory) < 0) {
        return false;
    }
    search = FindFirstFileW(pattern, &found);
    if (search == INVALID_HANDLE_VALUE) {
        return false;
    }
    do {
        if ((found.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0u ||
            swprintf(path, MAX_PATH, L"%ls\\%ls", directory, found.cFileName) < 0 ||
            !ac_test_pe_without_certificates(path) ||
            !ac_test_authenticode_key(path, key)) {
            continue;
        }
        ac_authenticode_verify(path, key, result);
        if (result->source == AC_AUTHENTICODE_SOURCE_CATALOG &&
            result->state == AC_AUTHENTICODE_VERIFIED) {
            FindClose(search);
            *loaded = GetModuleHandleW(found.cFileName) != NULL;
            return true;
        }
        ++*unsigned_seen;
        printf(
            "%ls: state %d, source %d, status 0x%08lx\n",
            path,
            (int)result->state,
            (int)result->source,
            (unsigned long)result->status);
        if (++verified == 32u) {
            /* Enough evidence that catalog verification does not work. */
            break;
        }
    } while (FindNextFileW(search, &found));
    FindClose(search);
    return false;
}

/*
 * Most Windows system files have no embedded signature: a catalog in the
 * system catalog database signs them. The case finds such a DLL, checks it
 * directly, then loads it (without running its code) if it is not yet a
 * module of this process, so that two scans check it as well. It is
 * skipped only when the host has no DLL without an embedded signature, and
 * fails when it has some but none verifies through a catalog.
 */
static void test_authenticode_catalog_signed_module(void)
{
    AcIntegrityFixture fixture;
    AcManifest manifest;
    AcManifestEnvelopeEntry rule;
    AcAuthenticodeResult result;
    AcAuthenticodeResult cached;
    AcAuthenticodeFileKey key;
    const AcIntegrityBaseline *baseline;
    wchar_t path[MAX_PATH];
    char json[AC_MANIFEST_PUBLISHER_JSON_SIZE];
    const wchar_t *name;
    HMODULE module = NULL;
    unsigned int unsigned_seen = 0;
    bool loaded = false;

    ac_authenticode_cache_reset();
    memset(&result, 0, sizeof(result));
    path[0] = L'\0';
    if (!ac_test_find_catalog_signed_dll(path, &key, &result, &loaded, &unsigned_seen)) {
        if (unsigned_seen == 0u) {
            g_skip_reason = "no system DLL without an embedded signature was found";
        } else {
            fprintf(
                stderr,
                "%u system DLL(s) without an embedded signature, none catalog-signed\n",
                unsigned_seen);
            AC_CHECK(false);
        }
        return;
    }
    name = wcsrchr(path, L'\\');
    name = name != NULL ? name + 1 : path;
    printf(
        "%ls: catalog signer \"%s\" (%s)\n",
        path,
        result.signer.subject,
        loaded ? "already loaded" : "loaded for the scan");

    /* No embedded signature, so a Microsoft catalog signs it. */
    AC_CHECK(result.state == AC_AUTHENTICODE_VERIFIED);
    AC_CHECK(result.source == AC_AUTHENTICODE_SOURCE_CATALOG);
    AC_CHECK(result.status == 0u && !result.from_cache);
    AC_CHECK(strncmp(result.signer.subject, "Microsoft ", 10u) == 0);
    ac_authenticode_verify(path, &key, &cached);
    AC_CHECK(cached.from_cache && cached.state == AC_AUTHENTICODE_VERIFIED);
    AC_CHECK(cached.source == AC_AUTHENTICODE_SOURCE_CATALOG);
    AC_CHECK(memcmp(&cached.signer, &result.signer, sizeof(cached.signer)) == 0);
    ac_manifest_publisher_json(&result, json, sizeof(json));
    AC_CHECK(strstr(
        json,
        "\"authenticode_status\":\"0x00000000\",\"signature_source\":\"catalog\",") != NULL);

    /* The catalog signer is matched like an embedded one. */
    memset(&rule, 0, sizeof(rule));
    rule.kind = AC_MANIFEST_ENVELOPE_PUBLISHER;
    rule.signer_kind = AC_MANIFEST_SIGNER_SUBJECT;
    (void)snprintf(rule.subject, sizeof(rule.subject), "%s", result.signer.subject);
    AC_CHECK(ac_wide_to_utf8(name, rule.file_name, sizeof(rule.file_name)));
    ac_manifest_init(&manifest);
    manifest.publishers = &rule;
    manifest.publisher_count = 1u;
    manifest.publisher_capacity = 1u;
    manifest.trusted = true;
    AC_CHECK(ac_manifest_match_publisher(&manifest, path, &result) == AC_MANIFEST_AUTHORIZED);
    rule.signer_kind = AC_MANIFEST_SIGNER_SHA256;
    memcpy(rule.sha256, result.signer.certificate_sha256, sizeof(rule.sha256));
    AC_CHECK(ac_manifest_match_publisher(&manifest, path, &result) == AC_MANIFEST_AUTHORIZED);
    rule.sha256[0] ^= 0xffu;
    AC_CHECK(ac_manifest_match_publisher(&manifest, path, &result) ==
             AC_MANIFEST_PUBLISHER_MISMATCH);
    /* `manifest` borrows `rule` and owns nothing, so it is not freed. */

    /* End to end, a scan authorizes the module through its catalog... */
    if (!loaded) {
        /* Mapped as an image and listed by the loader; no code runs. */
        module = LoadLibraryExW(path, NULL, DONT_RESOLVE_DLL_REFERENCES);
        AC_CHECK(module != NULL);
    }
    rule.signer_kind = AC_MANIFEST_SIGNER_SUBJECT;
    AC_CHECK(ac_test_scan_with_publisher_rule(&fixture, L"ac-manifest-catalog", &rule));
    if (fixture.context != NULL) {
        baseline = ac_test_find_baseline_by_name(fixture.context, name);
        AC_CHECK(baseline != NULL && baseline->manifest_reported);
    }
    AC_CHECK(!ac_test_log_contains(fixture.log_path, "\"reason\":\"manifest_publisher_"));
    AC_CHECK(!ac_test_log_contains(fixture.log_path, "\"reason\":\"manifest_signature_"));
    ac_test_integrity_teardown(&fixture);

    /* ...and reports a catalog signer that no entry names. */
    rule.signer_kind = AC_MANIFEST_SIGNER_SHA256;
    AC_CHECK(ac_test_scan_with_publisher_rule(&fixture, L"ac-manifest-catalog-other", &rule));
    AC_CHECK(ac_test_log_contains_both(
        fixture.log_path,
        "\"reason\":\"manifest_publisher_mismatch\"",
        "\"authenticode_status\":\"0x00000000\",\"signature_source\":\"catalog\","));
    ac_test_integrity_teardown(&fixture);
    if (module != NULL) {
        (void)FreeLibrary(module);
    }
    ac_authenticode_cache_reset();
}

static void test_kernel_thread_start_correlation(void)
{
    AcKernelClient client;
    AcLogger logger;
    AcRangeIndex ranges;
    wchar_t path[MAX_PATH];
    uint64_t mismatches = 0;

    AC_CHECK(ac_temp_log_path(path, MAX_PATH, L"ac-thread-correlation"));
    (void)_wremove(path);
    ac_kernel_client_init(&client);
    client.thread_observations[0].sequence = 1u;
    client.thread_observations[0].thread_id = 10u;
    client.thread_observations[0].creator_pid = 20u;
    client.thread_observations[0].start_address = 0x1010u;
    client.thread_observations[1].sequence = 2u;
    client.thread_observations[1].thread_id = 11u;
    client.thread_observations[1].creator_pid = 21u;
    client.thread_observations[1].start_address = 0x9000u;
    client.thread_observation_count = 2u;
    ac_range_index_init(&ranges);
    AC_CHECK(ac_range_index_add(&ranges, 0x1000u, 0x1000u));
    ac_range_index_finalize(&ranges);
    AC_CHECK(ac_logger_open(&logger, path, false, 0, 0));

    ac_kernel_client_correlate_scan(
        &client,
        &logger,
        GetCurrentProcessId(),
        7u,
        &ranges,
        &mismatches);

    AC_CHECK(mismatches == 0u);
    AC_CHECK(client.thread_observation_count == 0u);
    AC_CHECK(!client.telemetry_complete);
    ac_logger_close(&logger);
    AC_CHECK(ac_test_log_contains(
        path,
        "\"event\":\"kernel_thread_start_unlinked\""));
    AC_CHECK(ac_test_log_contains_both(
        path,
        "\"event\":\"kernel_thread_scan_correlation\"",
        "\"starts_suspicious_or_unavailable\":1"));
    ac_range_index_free(&ranges);
    (void)_wremove(path);
}

static DWORD WINAPI ac_test_thread_exits_immediately(LPVOID parameter)
{
    (void)parameter;
    return 0;
}

static uint64_t ac_test_thread_creation_time(HANDLE thread)
{
    FILETIME creation;
    FILETIME exit_time;
    FILETIME kernel_time;
    FILETIME user_time;

    if (!GetThreadTimes(
            thread,
            &creation,
            &exit_time,
            &kernel_time,
            &user_time)) {
        return 0;
    }
    return ((uint64_t)creation.dwHighDateTime << 32) |
        (uint64_t)creation.dwLowDateTime;
}

/*
 * Logs one thread observation through the scan correlation, against a
 * module range that contains its start address, and returns the log path.
 */
static bool ac_test_correlate_thread_observation(
    const AcKernelThreadObservation *observation,
    const wchar_t *stem,
    wchar_t *path,
    size_t path_capacity)
{
    AcKernelClient *client;
    AcLogger logger;
    AcRangeIndex ranges;
    uint64_t mismatches = 0;
    bool result = false;

    if (!ac_temp_log_path(path, path_capacity, stem)) {
        return false;
    }
    (void)_wremove(path);
    client = (AcKernelClient *)malloc(sizeof(*client));
    if (client == NULL) {
        return false;
    }
    ac_kernel_client_init(client);
    client->thread_observations[0] = *observation;
    client->thread_observation_count = 1u;
    ac_range_index_init(&ranges);
    if (ac_range_index_add(&ranges, 0x9000u, 0x1000u)) {
        ac_range_index_finalize(&ranges);
        if (ac_logger_open(&logger, path, false, 0, 0)) {
            ac_kernel_client_correlate_scan(
                client,
                &logger,
                GetCurrentProcessId(),
                9u,
                &ranges,
                &mismatches);
            ac_logger_close(&logger);
            result = client->thread_observation_count == 0u &&
                !client->telemetry_complete &&
                mismatches == 0u;
        }
    }
    ac_range_index_free(&ranges);
    free(client);
    return result;
}

static void test_kernel_thread_exited_before_query(void)
{
    AcKernelThreadObservation observation;
    AcThreadStartStatus status = AC_THREAD_START_TID_REUSED;
    wchar_t path[MAX_PATH];
    uint64_t start_address = 1u;
    DWORD owner_pid = 1u;
    DWORD thread_id = 0;
    unsigned int attempt;
    unsigned int poll;

    AC_CHECK(strcmp(
        ac_kernel_thread_start_reason(AC_THREAD_START_ACCESS_DENIED),
        "thread_query_access_denied") == 0);
    AC_CHECK(ac_kernel_classify_thread_start(
        NULL,
        ERROR_ACCESS_DENIED,
        GetCurrentProcessId(),
        0,
        &start_address,
        &owner_pid) == AC_THREAD_START_ACCESS_DENIED);
    AC_CHECK(ac_kernel_classify_thread_start(
        NULL,
        ERROR_INVALID_PARAMETER,
        GetCurrentProcessId(),
        0,
        &start_address,
        &owner_pid) == AC_THREAD_START_THREAD_EXITED);
    AC_CHECK(start_address == 0u && owner_pid == 0u);

    /*
     * A real thread that returns at once, whose last handle is closed
     * before the collector looks it up. Another thread can take the ID in
     * between; that is the reuse case, so try again with a new thread.
     */
    for (attempt = 0; attempt < 8u; ++attempt) {
        HANDLE thread = CreateThread(
            NULL,
            0,
            ac_test_thread_exits_immediately,
            NULL,
            0,
            &thread_id);
        uint64_t created;

        if (thread == NULL) {
            AC_CHECK(false);
            return;
        }
        AC_CHECK(WaitForSingleObject(thread, 10000u) == WAIT_OBJECT_0);
        created = ac_test_thread_creation_time(thread);
        AC_CHECK(created != 0u);
        CloseHandle(thread);

        /*
         * The thread object, and with it the ID, goes away once the last
         * reference to the exited thread is released; until then the
         * collector correctly reads the real start address.
         */
        for (poll = 0; poll < 250u; ++poll) {
            status = ac_kernel_resolve_thread_start(
                thread_id,
                GetCurrentProcessId(),
                created,
                &start_address,
                &owner_pid);
            if (status != AC_THREAD_START_RESOLVED) {
                break;
            }
            Sleep(20u);
        }
        if (status != AC_THREAD_START_TID_REUSED) {
            break;
        }
    }
    AC_CHECK(status == AC_THREAD_START_THREAD_EXITED);
    AC_CHECK(start_address == 0u);

    memset(&observation, 0, sizeof(observation));
    observation.sequence = 3u;
    observation.thread_id = (uint32_t)thread_id;
    observation.creator_pid = (uint32_t)GetCurrentProcessId();
    observation.start_status = (uint32_t)status;
    if (!ac_test_correlate_thread_observation(
            &observation,
            L"ac-thread-exited",
            path,
            sizeof(path) / sizeof(path[0]))) {
        AC_CHECK(false);
        return;
    }
    AC_CHECK(ac_test_log_contains_both(
        path,
        "\"severity\":\"info\"",
        "\"event\":\"kernel_thread_start_unavailable\""));
    AC_CHECK(ac_test_log_contains_both(
        path,
        "\"event\":\"kernel_thread_start_unavailable\"",
        "\"reason\":\"thread_exited_before_query\""));
    AC_CHECK(ac_test_log_contains_both(
        path,
        "\"event\":\"kernel_thread_scan_correlation\"",
        "\"threads_exited_before_query\":1"));
    AC_CHECK(!ac_test_log_contains(path, "kernel_thread_start_unlinked"));
    (void)_wremove(path);
}

static void test_kernel_thread_id_reused(void)
{
    AcKernelThreadObservation observation;
    STARTUPINFOW startup;
    PROCESS_INFORMATION child;
    wchar_t command[MAX_PATH + 16u];
    wchar_t path[MAX_PATH];
    HANDLE self;
    uint64_t created;
    uint64_t start_address = 0;
    DWORD owner_pid = 0;
    UINT directory_length;

    /* The thread ID names a live thread of the target: resolved. */
    self = OpenThread(
        THREAD_QUERY_INFORMATION | THREAD_QUERY_LIMITED_INFORMATION,
        FALSE,
        GetCurrentThreadId());
    if (self == NULL) {
        AC_CHECK(false);
        return;
    }
    created = ac_test_thread_creation_time(self);
    AC_CHECK(created != 0u);
    AC_CHECK(ac_kernel_classify_thread_start(
        self,
        ERROR_SUCCESS,
        GetCurrentProcessId(),
        created,
        &start_address,
        &owner_pid) == AC_THREAD_START_RESOLVED);
    AC_CHECK(start_address != 0u);
    AC_CHECK(owner_pid == GetCurrentProcessId());

    /* Same process, but created long after the driver saw the ID. */
    AC_CHECK(ac_kernel_classify_thread_start(
        self,
        ERROR_SUCCESS,
        GetCurrentProcessId(),
        created - 4u * AC_KERNEL_THREAD_CREATE_TOLERANCE_100NS,
        &start_address,
        &owner_pid) == AC_THREAD_START_TID_REUSED);
    AC_CHECK(start_address == 0u);
    AC_CHECK(owner_pid == GetCurrentProcessId());
    CloseHandle(self);

    /*
     * The thread ID names a thread of another process: a suspended child
     * stands in for the process that received the recycled ID.
     */
    directory_length = GetSystemDirectoryW(command, MAX_PATH);
    if (directory_length == 0 || directory_length >= MAX_PATH ||
        wcscat_s(command, sizeof(command) / sizeof(command[0]),
                 L"\\cmd.exe") != 0) {
        AC_CHECK(false);
        return;
    }
    memset(&startup, 0, sizeof(startup));
    startup.cb = (DWORD)sizeof(startup);
    memset(&child, 0, sizeof(child));
    if (!CreateProcessW(
            command,
            NULL,
            NULL,
            NULL,
            FALSE,
            CREATE_SUSPENDED | CREATE_NO_WINDOW,
            NULL,
            NULL,
            &startup,
            &child)) {
        AC_CHECK(false);
        return;
    }
    AC_CHECK(ac_kernel_classify_thread_start(
        child.hThread,
        ERROR_SUCCESS,
        GetCurrentProcessId(),
        0,
        &start_address,
        &owner_pid) == AC_THREAD_START_TID_REUSED);
    AC_CHECK(owner_pid == child.dwProcessId);
    AC_CHECK(start_address == 0u);
    AC_CHECK(ac_kernel_resolve_thread_start(
        child.dwThreadId,
        GetCurrentProcessId(),
        0,
        &start_address,
        &owner_pid) == AC_THREAD_START_TID_REUSED);
    AC_CHECK(owner_pid == child.dwProcessId);
    (void)TerminateProcess(child.hProcess, 0);
    (void)WaitForSingleObject(child.hProcess, 10000u);
    CloseHandle(child.hThread);
    CloseHandle(child.hProcess);

    /*
     * Even when the foreign thread's address lies outside every module of
     * the target, the observation must not become an unlinked start.
     */
    memset(&observation, 0, sizeof(observation));
    observation.sequence = 4u;
    observation.thread_id = (uint32_t)child.dwThreadId;
    observation.creator_pid = (uint32_t)GetCurrentProcessId();
    observation.start_address = 0x50000u;
    observation.start_status = (uint32_t)AC_THREAD_START_TID_REUSED;
    observation.observed_owner_pid = (uint32_t)owner_pid;
    if (!ac_test_correlate_thread_observation(
            &observation,
            L"ac-thread-reused",
            path,
            sizeof(path) / sizeof(path[0]))) {
        AC_CHECK(false);
        return;
    }
    AC_CHECK(ac_test_log_contains_both(
        path,
        "\"severity\":\"info\"",
        "\"event\":\"kernel_thread_start_tid_reused\""));
    AC_CHECK(ac_test_log_contains_both(
        path,
        "\"reason\":\"thread_id_reused\"",
        "\"reuse_evidence\":\"foreign_process\""));
    AC_CHECK(ac_test_log_contains_both(
        path,
        "\"event\":\"kernel_thread_scan_correlation\"",
        "\"thread_ids_reused\":1"));
    AC_CHECK(!ac_test_log_contains(path, "kernel_thread_start_unlinked"));
    AC_CHECK(!ac_test_log_contains(path, "0x50000"));
    (void)_wremove(path);
}

static void test_collector_attestation_current_image(void)
{
    AcCollectorAttestation result;

    AC_CHECK(ac_collector_attest(
        L"00112233445566778899aabbccddeeff",
        L"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        L"102132435465768798a9babbdcddedef",
        NULL,
        &result));
    AC_CHECK(result.complete);
    AC_CHECK(result.mapped_matches_disk);
    AC_CHECK(result.executable_sections > 0u);
    AC_CHECK(result.executable_bytes > 0u);
    AC_CHECK(strlen(result.file_sha256) == 64u);
    AC_CHECK(strlen(result.expected_mapped_sha256) == 64u);
    AC_CHECK(strcmp(
        result.expected_mapped_sha256,
        result.observed_mapped_sha256) == 0);
    AC_CHECK(strlen(result.response_sha256) == 64u);
    AC_CHECK(strcmp(result.collector_version, AC_AGENT_VERSION) == 0);
    AC_CHECK(strcmp(result.collector_build_id, result.file_sha256) == 0);
}

static void test_collector_attestation_nonce_binding(void)
{
    AcCollectorAttestation first;
    AcCollectorAttestation second;
    AcCollectorAttestation third;

    AC_CHECK(ac_collector_attest(
        L"00112233445566778899aabbccddeeff",
        L"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        L"102132435465768798a9babbdcddedef",
        NULL,
        &first));
    AC_CHECK(ac_collector_attest(
        L"00112233445566778899aabbccddeeff",
        L"100102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        L"102132435465768798a9babbdcddedef",
        NULL,
        &second));
    AC_CHECK(strcmp(first.file_sha256, second.file_sha256) == 0);
    AC_CHECK(strcmp(
        first.expected_mapped_sha256,
        second.expected_mapped_sha256) == 0);
    AC_CHECK(strcmp(first.nonce_sha256, second.nonce_sha256) != 0);
    AC_CHECK(strcmp(first.response_sha256, second.response_sha256) != 0);
    AC_CHECK(ac_collector_attest(
        L"00112233445566778899aabbccddeeff",
        L"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        L"ffffffffffffffffffffffffffffffff",
        NULL,
        &third));
    AC_CHECK(strcmp(first.response_sha256, third.response_sha256) != 0);
    AC_CHECK(strcmp(
        third.server_session_id,
        "ffffffffffffffffffffffffffffffff") == 0);
}

static void test_collector_attestation_rejects_invalid_challenge(void)
{
    AcCollectorAttestation result;

    AC_CHECK(!ac_collector_attest(
        L"short",
        L"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        L"102132435465768798a9babbdcddedef",
        NULL,
        &result));
    AC_CHECK(!ac_collector_attest(
        L"00112233445566778899aabbccddeeff",
        L"zz0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        L"102132435465768798a9babbdcddedef",
        NULL,
        &result));
    AC_CHECK(!ac_collector_attest(
        L"00112233445566778899aabbccddeeff",
        L"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        L"short",
        NULL,
        &result));
}

static bool ac_test_attest(
    const AcManifest *manifest,
    AcCollectorAttestation *result)
{
    return ac_collector_attest(
        L"00112233445566778899aabbccddeeff",
        L"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        L"102132435465768798a9babbdcddedef",
        manifest,
        result);
}

/* The response tells "no manifest", an unsigned pinned manifest and a signed
   one apart, and names the one that was loaded. */
static void test_collector_attestation_binds_manifest(void)
{
    static const char pinned[] =
        "ac-manifest-v1\n"
        "module 0000000000000000000000000000000000000000000000000000000000000000 test.dll\n";
    AcManifest manifest;
    AcManifestTrust trust;
    AcCollectorAttestation none;
    AcCollectorAttestation bound;
    uint8_t key[1][AC_ED25519_PUBLIC_KEY_SIZE];
    wchar_t path[MAX_PATH];
    wchar_t pin[AC_SHA256_HEX_SIZE];
    char digest[AC_SHA256_HEX_SIZE];
    uint64_t size = 0;

    ac_manifest_init(&manifest);
    ac_test_signed_trust(&trust, key);
    AC_CHECK(ac_temp_log_path(path, MAX_PATH, L"ac-attested-manifest"));
    AC_CHECK(ac_test_attest(NULL, &none));
    AC_CHECK(none.manifest_format == AC_ATTESTED_MANIFEST_NONE);

    AC_CHECK(ac_test_write_text_file(path, g_signed_manifest));
    AC_CHECK(ac_manifest_load_signed(&manifest, path, &trust));
    AC_CHECK(ac_test_attest(&manifest, &bound));
    AC_CHECK(bound.manifest_format == AC_ATTESTED_MANIFEST_V2);
    AC_CHECK(bound.manifest_sequence == 5u);
    AC_CHECK(strcmp(bound.manifest_build_id, manifest.envelope.build_id) == 0);
    AC_CHECK(strcmp(bound.manifest_sha256, manifest.file_sha256) == 0);
    AC_CHECK(strcmp(
        bound.observed_mapped_sha256,
        none.observed_mapped_sha256) == 0);
    AC_CHECK(strcmp(bound.response_sha256, none.response_sha256) != 0);

    /* A manifest that was not accepted counts as none. */
    manifest.trusted = false;
    AC_CHECK(ac_test_attest(&manifest, &bound));
    AC_CHECK(bound.manifest_format == AC_ATTESTED_MANIFEST_NONE);
    AC_CHECK(strcmp(bound.response_sha256, none.response_sha256) == 0);

    AC_CHECK(ac_test_write_text_file(path, pinned));
    AC_CHECK(ac_hash_file(path, digest, &size));
    ac_test_ascii_pin_to_wide(digest, pin);
    AC_CHECK(ac_manifest_load_pinned(&manifest, path, pin));
    AC_CHECK(ac_test_attest(&manifest, &bound));
    AC_CHECK(bound.manifest_format == AC_ATTESTED_MANIFEST_V1);
    AC_CHECK(bound.manifest_sequence == 0u);
    AC_CHECK(bound.manifest_build_id[0] == '\0');
    AC_CHECK(strcmp(bound.manifest_sha256, digest) == 0);
    AC_CHECK(strcmp(bound.response_sha256, none.response_sha256) != 0);

    ac_manifest_free(&manifest);
    (void)_wremove(path);
}

#if defined(_MSC_VER)
#define AC_TEST_NOINLINE __declspec(noinline)
#else
#define AC_TEST_NOINLINE __attribute__((noinline))
#endif

/* Nothing calls this function, so no thread can run it while the test below
   has one of its bytes changed. Its address is taken, which keeps the linker
   from dropping it, and its body is unlike the other victims (/OPT:ICF). */
AC_TEST_NOINLINE int ac_test_attestation_victim(int value);

AC_TEST_NOINLINE int ac_test_attestation_victim(int value)
{
    return (value * 29) ^ 0x2b17;
}

/* One changed byte in this executable's mapped code must change the answer to
   a challenge, and the original byte must bring the original answer back. */
static void test_collector_attestation_tampered_byte(void)
{
    int (*volatile victim_pointer)(int) = ac_test_attestation_victim;
    uint8_t *victim = (uint8_t *)(void *)(uintptr_t)victim_pointer;
    AcCollectorAttestation clean;
    AcCollectorAttestation tampered;
    AcCollectorAttestation restored;
    DWORD protection = 0;
    DWORD ignored = 0;
    uint8_t original;
    bool attested;

    AC_CHECK(ac_test_attest(NULL, &clean));
    AC_CHECK(clean.mapped_matches_disk);

    if (!VirtualProtect(victim, 1u, PAGE_EXECUTE_READWRITE, &protection)) {
        AC_CHECK(false);
        return;
    }
    original = victim[0];
    victim[0] = (uint8_t)(original ^ 0x01u);
    FlushInstructionCache(GetCurrentProcess(), victim, 1u);

    /* The byte is put back before anything is checked. */
    attested = ac_test_attest(NULL, &tampered);

    victim[0] = original;
    FlushInstructionCache(GetCurrentProcess(), victim, 1u);
    (void)VirtualProtect(victim, 1u, protection, &ignored);

    AC_CHECK(attested);
    AC_CHECK(!tampered.mapped_matches_disk);
    AC_CHECK(strcmp(
        tampered.observed_mapped_sha256,
        clean.observed_mapped_sha256) != 0);
    AC_CHECK(strcmp(tampered.response_sha256, clean.response_sha256) != 0);
    /* The file on disk, and what it should look like mapped, did not change. */
    AC_CHECK(strcmp(tampered.file_sha256, clean.file_sha256) == 0);
    AC_CHECK(strcmp(
        tampered.expected_mapped_sha256,
        clean.expected_mapped_sha256) == 0);

    AC_CHECK(ac_test_attest(NULL, &restored));
    AC_CHECK(restored.mapped_matches_disk);
    AC_CHECK(strcmp(
        restored.observed_mapped_sha256,
        clean.observed_mapped_sha256) == 0);
    AC_CHECK(strcmp(restored.response_sha256, clean.response_sha256) == 0);
}

typedef void (*AcCoreTestFunction)(void);

typedef struct AcCoreTestCase {
    const char *name;
    AcCoreTestFunction function;
} AcCoreTestCase;

static const AcCoreTestCase g_test_cases[] = {
    {"path_boundaries", test_path_boundaries},
    {"allow_roots", test_allow_roots},
    {"module_list_and_ranges", test_module_list_and_ranges},
    {"parent_directory", test_parent_directory},
    {"image_name_matching", test_image_name_matching},
    {"wide_to_utf8", test_wide_to_utf8},
    {"log_chain", test_log_chain_is_verifiable},
    {"log_rotation", test_log_rotation},
    {"log_rotation_rename_failure", test_log_rotation_rename_failure},
    {"policy_defaults", test_policy_defaults},
    {"least_privilege_process_access", test_open_process_uses_read_only_access},
    {"self_scan", test_scan_of_self_produces_events},
    {"integrity_clean_process", test_integrity_clean_process_has_no_findings},
    {"integrity_patched_text", test_integrity_reports_patched_text_rva},
    {"integrity_module_identity", test_integrity_reports_every_module_identity},
    {"integrity_budget_gap", test_integrity_budget_exhaustion_is_reported},
    {"integrity_hotpatch_classified", test_integrity_hotpatch_classified},
    {"integrity_control_table_modified", test_integrity_control_table_modified},
    {"integrity_guard_slot_hook", test_integrity_guard_slot_hook},
    {"driver_protocol_session", test_driver_protocol_session_layout},
    {"kernel_sequence_gap", test_kernel_sequence_gap_is_detected},
    {"kernel_drop_counter", test_kernel_drop_counter_is_monotonic},
    {"kernel_session_abandoned", test_kernel_previous_session_abandoned},
    {"kernel_registration_reason", test_kernel_registration_failure_reason},
    {"kernel_user_correlation", test_kernel_user_module_correlation},
    {"kernel_thread_correlation", test_kernel_thread_start_correlation},
    {"kernel_thread_exited_early", test_kernel_thread_exited_before_query},
    {"kernel_thread_tid_reused", test_kernel_thread_id_reused},
    {"attestation_current_image", test_collector_attestation_current_image},
    {"attestation_nonce_binding", test_collector_attestation_nonce_binding},
    {"attestation_invalid", test_collector_attestation_rejects_invalid_challenge},
    {"attestation_manifest", test_collector_attestation_binds_manifest},
    {"attestation_tampered_byte", test_collector_attestation_tampered_byte},
    {"dispatch_watch_pointer", test_dispatch_watch_pointer_parse},
    {"dispatch_watch_vtable", test_dispatch_watch_vtable_parse},
    {"dispatch_watch_invalid", test_dispatch_watch_rejects_invalid_specs},
    {"manifest_pinned_load", test_manifest_pinned_load_and_match},
    {"manifest_wrong_pin", test_manifest_rejects_wrong_pin},
    {"manifest_duplicate", test_manifest_rejects_duplicate_entry},
    {"manifest_signed_load", test_manifest_signed_load_and_match},
    {"manifest_signed_rejections", test_manifest_signed_rejections},
    {"manifest_integrity_violation", test_integrity_reports_manifest_violation},
    {"manifest_size_path", test_manifest_size_and_path_constraints},
    {"manifest_integrity_size_path", test_integrity_reports_manifest_size_and_path},
    {"manifest_publisher_entries", test_manifest_publisher_entries},
    {"manifest_publisher_unsigned", test_authenticode_unsigned_module},
    {"manifest_publisher_catalog", test_authenticode_catalog_signed_module},
    {"threat_process_indicators", test_threat_process_indicators},
    {"threat_device_indicators", test_threat_device_indicators},
    {"threat_posture_classification", test_threat_posture_classification},
    {"runtime_kernel_posture", test_runtime_kernel_posture_classification},
    {"threat_overlay_classification", test_threat_overlay_classification}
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
        const AcCoreTestCase *test_case = &g_test_cases[index];

        if (strcmp(argv[1], test_case->name) != 0) {
            continue;
        }

        g_failures = 0;
        g_skip_reason = NULL;
        test_case->function();

        if (g_failures != 0) {
            fprintf(
                stderr,
                "%d check(s) failed in core.%s\n",
                g_failures,
                test_case->name);
            return 1;
        }
        if (g_skip_reason != NULL) {
            printf("core.%s skipped: %s\n", test_case->name, g_skip_reason);
            return AC_TEST_SKIPPED;
        }

        printf("core.%s passed\n", test_case->name);
        return 0;
    }

    fprintf(stderr, "unknown core test case: %s\n", argv[1]);
    return 2;
}
