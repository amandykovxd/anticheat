#include "ac.h"

#include <inttypes.h>
#include <share.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define AC_MANIFEST_LINE_CAPACITY 2048u
#define AC_MANIFEST_MAX_ENTRIES 8192u

static bool ac_manifest_hex_digit(char value, uint8_t *digit_out)
{
    if (value >= '0' && value <= '9') {
        *digit_out = (uint8_t)(value - '0');
        return true;
    }
    if (value >= 'a' && value <= 'f') {
        *digit_out = (uint8_t)(value - 'a' + 10);
        return true;
    }
    if (value >= 'A' && value <= 'F') {
        *digit_out = (uint8_t)(value - 'A' + 10);
        return true;
    }
    return false;
}

static bool ac_manifest_parse_hex(
    const char *text,
    uint8_t output[AC_SHA256_DIGEST_SIZE])
{
    size_t index;

    if (text == NULL || strlen(text) != AC_SHA256_HEX_SIZE - 1u) {
        return false;
    }
    for (index = 0; index < AC_SHA256_DIGEST_SIZE; ++index) {
        uint8_t high;
        uint8_t low;
        if (!ac_manifest_hex_digit(text[index * 2u], &high) ||
            !ac_manifest_hex_digit(text[index * 2u + 1u], &low)) {
            return false;
        }
        output[index] = (uint8_t)((high << 4u) | low);
    }
    return true;
}

static bool ac_manifest_expected_pin(
    const wchar_t *expected,
    char pin[AC_SHA256_HEX_SIZE])
{
    size_t index;

    if (expected == NULL ||
        wcslen(expected) != AC_SHA256_HEX_SIZE - 1u) {
        return false;
    }
    for (index = 0; index < AC_SHA256_HEX_SIZE - 1u; ++index) {
        const wchar_t value = expected[index];
        if (!((value >= L'0' && value <= L'9') ||
              (value >= L'a' && value <= L'f') ||
              (value >= L'A' && value <= L'F'))) {
            return false;
        }
        pin[index] = (char)value;
    }
    pin[AC_SHA256_HEX_SIZE - 1u] = '\0';
    return true;
}

static bool ac_manifest_hash_stream(
    FILE *file,
    char observed[AC_SHA256_HEX_SIZE],
    uint64_t *size_out)
{
    AcSha256 hash;
    uint8_t buffer[4096];
    uint64_t size = 0;

    ac_sha256_init(&hash);
    for (;;) {
        const size_t read_count = fread(buffer, 1u, sizeof(buffer), file);
        if (read_count != 0) {
            if (UINT64_MAX - size < read_count) {
                return false;
            }
            ac_sha256_update(&hash, buffer, read_count);
            size += read_count;
        }
        if (read_count != sizeof(buffer)) {
            if (ferror(file)) {
                return false;
            }
            break;
        }
    }
    if (size == 0 || fseek(file, 0, SEEK_SET) != 0) {
        return false;
    }
    clearerr(file);
    ac_sha256_final(&hash, buffer);
    ac_sha256_to_hex(buffer, observed);
    *size_out = size;
    return true;
}

static const wchar_t *ac_manifest_base_name(const wchar_t *path)
{
    const wchar_t *backslash;
    const wchar_t *slash;
    const wchar_t *base;

    if (path == NULL) {
        return L"";
    }
    backslash = wcsrchr(path, L'\\');
    slash = wcsrchr(path, L'/');
    base = path;
    if (backslash != NULL && backslash + 1u > base) {
        base = backslash + 1u;
    }
    if (slash != NULL && slash + 1u > base) {
        base = slash + 1u;
    }
    return base;
}

/*
 * `relative_path_utf8` is NULL or empty when the entry has no path
 * constraint; the envelope parser has already rejected '\', ':', empty, "."
 * and ".." segments, so replacing '/' with '\' yields a relative Win32 path.
 */
static bool ac_manifest_push(
    AcManifest *manifest,
    AcManifestKind kind,
    const uint8_t digest[AC_SHA256_DIGEST_SIZE],
    const char *file_name_utf8,
    const uint64_t *size,
    const char *relative_path_utf8)
{
    AcManifestEntry entry;
    int required;
    size_t index;

    if (manifest->count > manifest->capacity ||
        manifest->count >= AC_MANIFEST_MAX_ENTRIES ||
        file_name_utf8 == NULL || file_name_utf8[0] == '\0' ||
        strchr(file_name_utf8, '/') != NULL ||
        strchr(file_name_utf8, '\\') != NULL ||
        strchr(file_name_utf8, ':') != NULL ||
        (relative_path_utf8 != NULL &&
         (strchr(relative_path_utf8, '\\') != NULL ||
          strchr(relative_path_utf8, ':') != NULL))) {
        return false;
    }

    memset(&entry, 0, sizeof(entry));
    entry.kind = kind;
    memcpy(entry.sha256, digest, sizeof(entry.sha256));
    if (size != NULL) {
        entry.has_size = true;
        entry.size = *size;
    }
    required = MultiByteToWideChar(
        CP_UTF8,
        MB_ERR_INVALID_CHARS,
        file_name_utf8,
        -1,
        entry.file_name,
        (int)(sizeof(entry.file_name) / sizeof(entry.file_name[0])));
    if (required <= 0) {
        return false;
    }
    if (relative_path_utf8 != NULL && relative_path_utf8[0] != '\0') {
        wchar_t *cursor;

        required = MultiByteToWideChar(
            CP_UTF8,
            MB_ERR_INVALID_CHARS,
            relative_path_utf8,
            -1,
            entry.relative_path,
            (int)(sizeof(entry.relative_path) / sizeof(entry.relative_path[0])));
        if (required <= 0) {
            return false;
        }
        for (cursor = entry.relative_path; *cursor != L'\0'; ++cursor) {
            if (*cursor == L'/') {
                *cursor = L'\\';
            }
        }
    }

    for (index = 0; index < manifest->count; ++index) {
        if (manifest->entries[index].kind == kind &&
            _wcsicmp(
                manifest->entries[index].file_name,
                entry.file_name) == 0) {
            return false;
        }
    }

    if (manifest->count == manifest->capacity) {
        const size_t new_capacity = manifest->capacity == 0
            ? 64u
            : manifest->capacity * 2u;
        AcManifestEntry *candidate = (AcManifestEntry *)realloc(
            manifest->entries,
            new_capacity * sizeof(*candidate));
        if (candidate == NULL) {
            return false;
        }
        manifest->entries = candidate;
        manifest->capacity = new_capacity;
    }
    if (manifest->entries == NULL || manifest->count >= manifest->capacity) {
        return false;
    }
    manifest->entries[manifest->count] = entry;
    ++manifest->count;
    return true;
}

/* ASCII case-insensitive comparison of UTF-8 publisher patterns. */
static bool ac_manifest_same_pattern(const char *left, const char *right)
{
    for (;; ++left, ++right) {
        char a = *left;
        char b = *right;

        if (a >= 'A' && a <= 'Z') {
            a = (char)(a - 'A' + 'a');
        }
        if (b >= 'A' && b <= 'Z') {
            b = (char)(b - 'A' + 'a');
        }
        if (a != b) {
            return false;
        }
        if (a == '\0') {
            return true;
        }
    }
}

/* One publisher entry per signer and pattern (case-insensitive). */
static bool ac_manifest_push_publisher(
    AcManifest *manifest,
    const AcManifestEnvelopeEntry *entry)
{
    size_t index;

    if (entry->kind != AC_MANIFEST_ENVELOPE_PUBLISHER ||
        manifest->publisher_count > manifest->publisher_capacity ||
        manifest->publisher_count >= AC_MANIFEST_MAX_ENTRIES) {
        return false;
    }
    for (index = 0; index < manifest->publisher_count; ++index) {
        const AcManifestEnvelopeEntry *existing = &manifest->publishers[index];

        if (existing->signer_kind == entry->signer_kind &&
            memcmp(existing->sha256, entry->sha256, sizeof(entry->sha256)) == 0 &&
            strcmp(existing->subject, entry->subject) == 0 &&
            ac_manifest_same_pattern(existing->file_name, entry->file_name)) {
            return false;
        }
    }
    if (manifest->publisher_count == manifest->publisher_capacity) {
        const size_t new_capacity = manifest->publisher_capacity == 0
            ? 8u
            : manifest->publisher_capacity * 2u;
        AcManifestEnvelopeEntry *candidate = (AcManifestEnvelopeEntry *)realloc(
            manifest->publishers,
            new_capacity * sizeof(*candidate));
        if (candidate == NULL) {
            return false;
        }
        manifest->publishers = candidate;
        manifest->publisher_capacity = new_capacity;
    }
    if (manifest->publishers == NULL ||
        manifest->publisher_count >= manifest->publisher_capacity) {
        return false;
    }
    manifest->publishers[manifest->publisher_count] = *entry;
    ++manifest->publisher_count;
    return true;
}

void ac_manifest_init(AcManifest *manifest)
{
    if (manifest != NULL) {
        memset(manifest, 0, sizeof(*manifest));
    }
}

void ac_manifest_free(AcManifest *manifest)
{
    if (manifest == NULL) {
        return;
    }
    free(manifest->entries);
    free(manifest->publishers);
    ac_manifest_init(manifest);
}

bool ac_manifest_load_pinned(
    AcManifest *manifest,
    const wchar_t *path,
    const wchar_t *expected_sha256)
{
    FILE *file;
    char expected[AC_SHA256_HEX_SIZE];
    char observed[AC_SHA256_HEX_SIZE];
    char line[AC_MANIFEST_LINE_CAPACITY];
    bool header_seen = false;
    uint64_t file_size = 0;

    if (manifest == NULL || path == NULL ||
        !ac_manifest_expected_pin(expected_sha256, expected)) {
        SetLastError(ERROR_INVALID_DATA);
        return false;
    }

    ac_manifest_free(manifest);
    file = _wfsopen(path, L"rb", _SH_DENYWR);
    if (file == NULL) {
        return false;
    }
    if (!ac_manifest_hash_stream(file, observed, &file_size) ||
        _stricmp(expected, observed) != 0) {
        goto fail;
    }

    memset(line, 0, sizeof(line));
    while (fgets(line, (int)sizeof(line), file) != NULL) {
        char *context = NULL;
        char *kind_text;
        char *digest_text;
        char *file_name;
        char *extra;
        uint8_t digest[AC_SHA256_DIGEST_SIZE];
        const size_t length = strlen(line);
        const size_t offset = strspn(line, " \t");

        if (length == sizeof(line) - 1u && line[length - 1u] != '\n') {
            goto fail;
        }
        if (offset >= length || line[offset] == '\r' ||
            line[offset] == '\n' || line[offset] == '#') {
            continue;
        }
        line[offset + strcspn(line + offset, "\r\n")] = '\0';

        if (!header_seen) {
            if (strcmp(line + offset, "ac-manifest-v1") != 0) {
                goto fail;
            }
            header_seen = true;
            continue;
        }

        kind_text = strtok_s(line + offset, " \t", &context);
        digest_text = strtok_s(NULL, " \t", &context);
        file_name = strtok_s(NULL, " \t", &context);
        extra = strtok_s(NULL, " \t", &context);
        if (kind_text == NULL || digest_text == NULL ||
            file_name == NULL || extra != NULL ||
            !ac_manifest_parse_hex(digest_text, digest)) {
            goto fail;
        }
        if (strcmp(kind_text, "module") == 0) {
            if (!ac_manifest_push(
                    manifest,
                    AC_MANIFEST_MODULE,
                    digest,
                    file_name,
                    NULL,
                    NULL)) {
                goto fail;
            }
        } else if (strcmp(kind_text, "driver") == 0) {
            if (!ac_manifest_push(
                    manifest,
                    AC_MANIFEST_DRIVER,
                    digest,
                    file_name,
                    NULL,
                    NULL)) {
                goto fail;
            }
        } else {
            goto fail;
        }
    }

    if (ferror(file) || !header_seen || manifest->count == 0) {
        goto fail;
    }
    (void)fclose(file);
    (void)strcpy_s(
        manifest->file_sha256,
        sizeof(manifest->file_sha256),
        observed);
    manifest->trusted = true;
    return true;

fail:
    (void)fclose(file);
    ac_manifest_free(manifest);
    SetLastError(ERROR_INVALID_DATA);
    return false;
}

static bool ac_manifest_envelope_entry(
    void *user,
    const AcManifestEnvelopeEntry *entry)
{
    if (entry->kind == AC_MANIFEST_ENVELOPE_PUBLISHER) {
        return ac_manifest_push_publisher((AcManifest *)user, entry);
    }
    return ac_manifest_push(
        (AcManifest *)user,
        entry->kind == AC_MANIFEST_ENVELOPE_DRIVER
            ? AC_MANIFEST_DRIVER : AC_MANIFEST_MODULE,
        entry->sha256,
        entry->file_name,
        entry->has_size ? &entry->size : NULL,
        entry->path);
}

static bool ac_manifest_read_bounded(
    FILE *file,
    uint8_t **data_out,
    size_t *size_out)
{
    uint8_t *data;
    size_t size = 0;

    *data_out = NULL;
    *size_out = 0;
    /* One extra byte detects documents above the envelope limit. */
    data = (uint8_t *)malloc(AC_MANIFEST_ENVELOPE_MAX_BYTES + 1u);
    if (data == NULL) {
        return false;
    }
    for (;;) {
        const size_t read_count = fread(
            data + size,
            1u,
            AC_MANIFEST_ENVELOPE_MAX_BYTES + 1u - size,
            file);
        size += read_count;
        if (read_count == 0 || size > AC_MANIFEST_ENVELOPE_MAX_BYTES) {
            break;
        }
    }
    if (ferror(file) || size == 0 || size > AC_MANIFEST_ENVELOPE_MAX_BYTES) {
        free(data);
        return false;
    }
    *data_out = data;
    *size_out = size;
    return true;
}

bool ac_manifest_load_signed(
    AcManifest *manifest,
    const wchar_t *path,
    const AcManifestTrust *trust)
{
    FILE *file;
    uint8_t *data = NULL;
    size_t size = 0;
    uint8_t digest[AC_SHA256_DIGEST_SIZE];
    char expected[AC_SHA256_HEX_SIZE];
    char observed[AC_SHA256_HEX_SIZE];
    AcManifestEnvelopeTrust envelope_trust;
    AcManifestEnvelopeStatus status;

    if (manifest == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return false;
    }
    ac_manifest_free(manifest);
    if (path == NULL || trust == NULL ||
        trust->public_keys == NULL || trust->public_key_count == 0 ||
        trust->public_key_count > AC_MANIFEST_ENVELOPE_MAX_KEYS ||
        (trust->expected_sha256 != NULL &&
         !ac_manifest_expected_pin(trust->expected_sha256, expected))) {
        manifest->rejection_reason = "invalid_trust_configuration";
        SetLastError(ERROR_INVALID_DATA);
        return false;
    }

    file = _wfsopen(path, L"rb", _SH_DENYWR);
    if (file == NULL) {
        manifest->rejection_reason = "unreadable";
        return false;
    }
    if (!ac_manifest_read_bounded(file, &data, &size)) {
        (void)fclose(file);
        manifest->rejection_reason = "unreadable";
        SetLastError(ERROR_INVALID_DATA);
        return false;
    }
    (void)fclose(file);

    ac_sha256(data, size, digest);
    ac_sha256_to_hex(digest, observed);
    if (trust->expected_sha256 != NULL && _stricmp(expected, observed) != 0) {
        free(data);
        manifest->rejection_reason = "hash_pin_mismatch";
        SetLastError(ERROR_INVALID_DATA);
        return false;
    }

    envelope_trust.public_keys = trust->public_keys;
    envelope_trust.key_count = trust->public_key_count;
    envelope_trust.now_unix = trust->now_unix;
    envelope_trust.minimum_sequence = trust->minimum_sequence;
    status = ac_manifest_envelope_verify(
        data,
        size,
        &envelope_trust,
        &manifest->envelope,
        ac_manifest_envelope_entry,
        manifest);
    free(data);
    if (status != AC_MANIFEST_ENVELOPE_OK) {
        ac_manifest_free(manifest);
        manifest->rejection_reason = ac_manifest_envelope_status_name(status);
        SetLastError(ERROR_INVALID_DATA);
        return false;
    }
    (void)strcpy_s(manifest->file_sha256, sizeof(manifest->file_sha256), observed);
    manifest->signed_envelope = true;
    manifest->trusted = true;
    return true;
}

const AcManifestEntry *ac_manifest_lookup(
    const AcManifest *manifest,
    AcManifestKind kind,
    const wchar_t *path)
{
    const wchar_t *file_name = ac_manifest_base_name(path);
    size_t index;

    if (manifest == NULL || !manifest->trusted || file_name[0] == L'\0') {
        return NULL;
    }
    for (index = 0; index < manifest->count; ++index) {
        const AcManifestEntry *entry = &manifest->entries[index];
        if (entry->kind == kind &&
            _wcsicmp(entry->file_name, file_name) == 0) {
            return entry;
        }
    }
    return NULL;
}

/*
 * True when `path` is exactly `application_root` + '\' + the entry's
 * relative path. The comparison is by component text only: the root is the
 * collector's own view of the target's image directory, so both sides come
 * from the same loader-reported path form.
 */
static bool ac_manifest_path_matches(
    const AcManifestEntry *entry,
    const wchar_t *application_root,
    const wchar_t *path)
{
    size_t root_length;

    if (entry->relative_path[0] == L'\0') {
        return true;
    }
    if (application_root == NULL || path == NULL) {
        return false;
    }
    root_length = wcslen(application_root);
    while (root_length != 0 &&
           (application_root[root_length - 1u] == L'\\' ||
            application_root[root_length - 1u] == L'/')) {
        --root_length;
    }
    if (root_length == 0 ||
        wcslen(path) <= root_length ||
        _wcsnicmp(path, application_root, root_length) != 0 ||
        path[root_length] != L'\\') {
        return false;
    }
    return _wcsicmp(path + root_length + 1u, entry->relative_path) == 0;
}

AcManifestMatch ac_manifest_match_size(
    const AcManifest *manifest,
    AcManifestKind kind,
    const wchar_t *path,
    uint64_t file_size)
{
    const AcManifestEntry *entry = ac_manifest_lookup(manifest, kind, path);

    if (entry == NULL) {
        return AC_MANIFEST_NOT_LISTED;
    }
    return entry->has_size && entry->size != file_size
        ? AC_MANIFEST_SIZE_MISMATCH
        : AC_MANIFEST_AUTHORIZED;
}

AcManifestMatch ac_manifest_match(
    const AcManifest *manifest,
    AcManifestKind kind,
    const wchar_t *application_root,
    const wchar_t *path,
    uint64_t file_size,
    const uint8_t sha256[AC_SHA256_DIGEST_SIZE])
{
    const AcManifestEntry *entry;

    if (sha256 == NULL) {
        return AC_MANIFEST_NOT_LISTED;
    }
    entry = ac_manifest_lookup(manifest, kind, path);
    if (entry == NULL) {
        return AC_MANIFEST_NOT_LISTED;
    }
    if (entry->has_size && entry->size != file_size) {
        return AC_MANIFEST_SIZE_MISMATCH;
    }
    if (memcmp(entry->sha256, sha256, AC_SHA256_DIGEST_SIZE) != 0) {
        return AC_MANIFEST_HASH_MISMATCH;
    }
    return ac_manifest_path_matches(entry, application_root, path)
        ? AC_MANIFEST_AUTHORIZED
        : AC_MANIFEST_PATH_MISMATCH;
}

AcManifestMatch ac_manifest_match_hex(
    const AcManifest *manifest,
    AcManifestKind kind,
    const wchar_t *application_root,
    const wchar_t *path,
    uint64_t file_size,
    const char *sha256_hex)
{
    uint8_t digest[AC_SHA256_DIGEST_SIZE];

    if (!ac_manifest_parse_hex(sha256_hex, digest)) {
        return AC_MANIFEST_HASH_MISMATCH;
    }
    return ac_manifest_match(
        manifest, kind, application_root, path, file_size, digest);
}

/* The base name of `path` as UTF-8, or false when it does not fit. */
static bool ac_manifest_base_name_utf8(
    const wchar_t *path,
    char output[AC_MANIFEST_ENVELOPE_FILE_NAME_SIZE * 3u])
{
    const wchar_t *base = ac_manifest_base_name(path);

    return base[0] != L'\0' &&
           ac_wide_to_utf8(base, output, AC_MANIFEST_ENVELOPE_FILE_NAME_SIZE * 3u);
}

bool ac_manifest_publisher_applies(
    const AcManifest *manifest,
    AcManifestKind kind,
    const wchar_t *path)
{
    char name[AC_MANIFEST_ENVELOPE_FILE_NAME_SIZE * 3u];
    size_t index;

    if (manifest == NULL || !manifest->trusted || kind != AC_MANIFEST_MODULE ||
        manifest->publisher_count == 0 ||
        ac_manifest_lookup(manifest, kind, path) != NULL ||
        !ac_manifest_base_name_utf8(path, name)) {
        return false;
    }
    for (index = 0; index < manifest->publisher_count; ++index) {
        if (ac_manifest_pattern_match(manifest->publishers[index].file_name, name)) {
            return true;
        }
    }
    return false;
}

AcManifestMatch ac_manifest_match_publisher(
    const AcManifest *manifest,
    const wchar_t *path,
    const AcAuthenticodeResult *result)
{
    char name[AC_MANIFEST_ENVELOPE_FILE_NAME_SIZE * 3u];
    size_t index;

    if (result == NULL ||
        !ac_manifest_publisher_applies(manifest, AC_MANIFEST_MODULE, path) ||
        !ac_manifest_base_name_utf8(path, name)) {
        return AC_MANIFEST_NOT_LISTED;
    }
    switch (result->state) {
    case AC_AUTHENTICODE_VERIFIED:
        break;
    case AC_AUTHENTICODE_UNSIGNED:
        return AC_MANIFEST_UNSIGNED;
    case AC_AUTHENTICODE_INVALID:
        return AC_MANIFEST_SIGNATURE_INVALID;
    case AC_AUTHENTICODE_UNVERIFIED:
        return AC_MANIFEST_SIGNATURE_UNVERIFIED;
    }
    if (result->state != AC_AUTHENTICODE_VERIFIED) {
        return AC_MANIFEST_SIGNATURE_UNVERIFIED;
    }
    for (index = 0; index < manifest->publisher_count; ++index) {
        const AcManifestEnvelopeEntry *entry = &manifest->publishers[index];

        if (ac_manifest_pattern_match(entry->file_name, name) &&
            ac_manifest_signer_matches(entry, &result->signer)) {
            return AC_MANIFEST_AUTHORIZED;
        }
    }
    return AC_MANIFEST_PUBLISHER_MISMATCH;
}

/* JSON value of `signature_source`: the signature a result describes. */
static const char *ac_authenticode_source_json(AcAuthenticodeSource source)
{
    switch (source) {
    case AC_AUTHENTICODE_SOURCE_EMBEDDED:
        return "\"embedded\"";
    case AC_AUTHENTICODE_SOURCE_CATALOG:
        return "\"catalog\"";
    case AC_AUTHENTICODE_SOURCE_NONE:
        break;
    }
    return "null";
}

void ac_manifest_publisher_json(
    const AcAuthenticodeResult *result,
    char *output,
    size_t output_capacity)
{
    char thumbprint[AC_SHA256_HEX_SIZE];
    char escaped[AC_MANIFEST_ENVELOPE_SUBJECT_SIZE * 6u];

    if (output == NULL || output_capacity == 0) {
        return;
    }
    output[0] = '\0';
    if (result == NULL) {
        return;
    }
    if (result->state != AC_AUTHENTICODE_VERIFIED) {
        (void)snprintf(
            output,
            output_capacity,
            "\"signer_sha256\":null,\"signer_subject\":null,"
            "\"authenticode_status\":\"0x%08" PRIx32 "\",\"signature_source\":%s,",
            result->status,
            ac_authenticode_source_json(result->source));
        return;
    }
    ac_sha256_to_hex(result->signer.certificate_sha256, thumbprint);
    if (result->signer.subject[0] == '\0' ||
        !ac_json_escape(result->signer.subject, escaped, sizeof(escaped))) {
        (void)snprintf(
            output,
            output_capacity,
            "\"signer_sha256\":\"%s\",\"signer_subject\":null,"
            "\"authenticode_status\":\"0x%08" PRIx32 "\",\"signature_source\":%s,",
            thumbprint,
            result->status,
            ac_authenticode_source_json(result->source));
        return;
    }
    (void)snprintf(
        output,
        output_capacity,
        "\"signer_sha256\":\"%s\",\"signer_subject\":\"%s\","
        "\"authenticode_status\":\"0x%08" PRIx32 "\",\"signature_source\":%s,",
        thumbprint,
        escaped,
        result->status,
        ac_authenticode_source_json(result->source));
}

AcSeverity ac_manifest_violation_severity(AcManifestMatch match)
{
    return match == AC_MANIFEST_PATH_MISMATCH ||
           match == AC_MANIFEST_SIGNATURE_UNVERIFIED
        ? AC_SEVERITY_MEDIUM
        : AC_SEVERITY_HIGH;
}

void ac_manifest_constraint_json(
    const AcManifestEntry *entry,
    AcManifestMatch match,
    char *output,
    size_t output_capacity)
{
    wchar_t relative[AC_MANIFEST_ENVELOPE_PATH_SIZE];
    char utf8[AC_MANIFEST_ENVELOPE_PATH_SIZE * 3u];
    char escaped[AC_MANIFEST_ENVELOPE_PATH_SIZE * 6u];
    size_t index;

    if (output == NULL || output_capacity == 0) {
        return;
    }
    output[0] = '\0';
    if (entry == NULL) {
        return;
    }
    if (match == AC_MANIFEST_SIZE_MISMATCH && entry->has_size) {
        (void)snprintf(
            output,
            output_capacity,
            "\"expected_size\":%" PRIu64 ",",
            entry->size);
        return;
    }
    if (match != AC_MANIFEST_PATH_MISMATCH || entry->relative_path[0] == L'\0') {
        return;
    }
    for (index = 0; index < AC_MANIFEST_ENVELOPE_PATH_SIZE; ++index) {
        relative[index] = entry->relative_path[index] == L'\\'
            ? L'/' : entry->relative_path[index];
        if (relative[index] == L'\0') {
            break;
        }
    }
    relative[AC_MANIFEST_ENVELOPE_PATH_SIZE - 1u] = L'\0';
    if (!ac_wide_to_utf8(relative, utf8, sizeof(utf8)) ||
        !ac_json_escape(utf8, escaped, sizeof(escaped))) {
        return;
    }
    (void)snprintf(output, output_capacity, "\"expected_path\":\"%s\",", escaped);
}

const char *ac_manifest_match_reason(AcManifestMatch match, AcManifestKind kind)
{
    switch (match) {
    case AC_MANIFEST_AUTHORIZED:
        return "manifest_authorized";
    case AC_MANIFEST_HASH_MISMATCH:
        return "manifest_hash_mismatch";
    case AC_MANIFEST_SIZE_MISMATCH:
        return "manifest_size_mismatch";
    case AC_MANIFEST_PATH_MISMATCH:
        return "manifest_path_mismatch";
    case AC_MANIFEST_PUBLISHER_MISMATCH:
        return "manifest_publisher_mismatch";
    case AC_MANIFEST_UNSIGNED:
        return "manifest_publisher_unsigned";
    case AC_MANIFEST_SIGNATURE_INVALID:
        return "manifest_signature_invalid";
    case AC_MANIFEST_SIGNATURE_UNVERIFIED:
        return "manifest_signature_unverified";
    case AC_MANIFEST_NOT_LISTED:
        break;
    }
    return kind == AC_MANIFEST_DRIVER
        ? "driver_not_in_manifest"
        : "module_not_in_manifest";
}
