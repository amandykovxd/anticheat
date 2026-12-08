#if defined(_MSC_VER) && !defined(_CRT_SECURE_NO_WARNINGS)
#define _CRT_SECURE_NO_WARNINGS
#endif

#include "jsonl_log.h"

#include "text.h"

#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

/* ,"chain":"<64 hex>"} plus a terminator, with headroom. */
#define AC_JSONL_SUFFIX_CAPACITY 128u
/* Large enough for the record header, a 255-byte escaped event name and the
 * placeholder details, so an oversized record never leaves a sequence gap. */
#define AC_JSONL_MIN_BODY_CAPACITY 1024u
/* ".<generation>" for any unsigned int, plus a terminator. */
#define AC_JSONL_SUFFIX_DIGITS 16u

static void ac_jsonl_measure(AcJsonlLogger *logger)
{
    long size;

    logger->bytes_written = 0;
    if (logger->file != NULL && fseek(logger->file, 0, SEEK_END) == 0) {
        size = ftell(logger->file);
        if (size > 0) {
            logger->bytes_written = (uint64_t)size;
        }
    }
}

static bool ac_jsonl_reopen(AcJsonlLogger *logger, const char *mode)
{
    logger->file = fopen(logger->path, mode);
    ac_jsonl_measure(logger);
    return logger->file != NULL;
}

/*
 * Shifts <path>.N-1 to <path>.N, the active file to <path>.1 and opens a new
 * active file. The renames keep each file's identity, which is how
 * telemetry_shipper.py follows a cursor into a rotated generation. Returns
 * false when the active file could not be moved aside; it is then reopened
 * for appending so that no retained record is truncated.
 */
static bool ac_jsonl_rotate(AcJsonlLogger *logger)
{
    const size_t capacity = strlen(logger->path) + AC_JSONL_SUFFIX_DIGITS;
    char *from;
    char *to;
    unsigned int index;
    bool moved = true;

    if (logger->file != NULL) {
        (void)fclose(logger->file);
        logger->file = NULL;
    }

    if (logger->generations > 0) {
        from = (char *)malloc(capacity);
        to = (char *)malloc(capacity);
        if (from == NULL || to == NULL) {
            free(from);
            free(to);
            moved = false;
        } else {
            (void)snprintf(to, capacity, "%s.%u", logger->path, logger->generations);
            (void)remove(to);
            for (index = logger->generations; index > 1u; --index) {
                (void)snprintf(from, capacity, "%s.%u", logger->path, index - 1u);
                (void)snprintf(to, capacity, "%s.%u", logger->path, index);
                (void)rename(from, to);
            }
            (void)snprintf(to, capacity, "%s.1", logger->path);
            (void)remove(to);
            moved = rename(logger->path, to) == 0;
            free(from);
            free(to);
        }
    }

    if (!moved) {
        if (ac_jsonl_reopen(logger, "ab")) {
            /* Retry only after another max_bytes have been written. */
            logger->bytes_written = 0;
        }
        return false;
    }
    (void)ac_jsonl_reopen(logger, "wb");
    return true;
}

static void ac_jsonl_write(AcJsonlLogger *logger, const char *line, size_t length)
{
    if (logger->file == NULL) {
        ++logger->write_failures;
    } else if (fwrite(line, 1u, length, logger->file) != length ||
               fputc('\n', logger->file) == EOF ||
               fflush(logger->file) != 0) {
        ++logger->write_failures;
        clearerr(logger->file);
    } else {
        logger->bytes_written += (uint64_t)length + 1u;
    }

    if (logger->mirror) {
        (void)fwrite(line, 1u, length, stdout);
        (void)fputc('\n', stdout);
        (void)fflush(stdout);
    }
}

bool ac_jsonl_logger_open(
    AcJsonlLogger *logger,
    const char *path,
    size_t body_capacity,
    uint64_t max_bytes,
    unsigned int generations,
    bool mirror,
    const uint8_t seed[AC_SHA256_DIGEST_SIZE])
{
    size_t path_length;

    if (logger == NULL) {
        return false;
    }
    memset(logger, 0, sizeof(*logger));
    if (path == NULL || path[0] == '\0' || seed == NULL ||
        body_capacity < AC_JSONL_MIN_BODY_CAPACITY ||
        body_capacity > SIZE_MAX - AC_JSONL_SUFFIX_CAPACITY ||
        generations > AC_JSONL_MAX_GENERATIONS) {
        return false;
    }

    path_length = strlen(path);
    logger->path = (char *)malloc(path_length + 1u);
    logger->body = (char *)malloc(body_capacity);
    logger->line = (char *)malloc(body_capacity + AC_JSONL_SUFFIX_CAPACITY);
    if (logger->path == NULL || logger->body == NULL || logger->line == NULL) {
        ac_jsonl_logger_close(logger);
        return false;
    }
    memcpy(logger->path, path, path_length + 1u);
    logger->body_capacity = body_capacity;
    logger->max_bytes = max_bytes;
    logger->generations = generations;
    logger->mirror = mirror;
    memcpy(logger->chain, seed, AC_SHA256_DIGEST_SIZE);

    if (!ac_jsonl_reopen(logger, "ab")) {
        ac_jsonl_logger_close(logger);
        return false;
    }
    return true;
}

static int ac_jsonl_format_body(
    AcJsonlLogger *logger,
    uint64_t sequence,
    const char *timestamp,
    const char *severity,
    const char *escaped_event,
    long pid,
    const char *details)
{
    return snprintf(
        logger->body,
        logger->body_capacity,
        "{\"seq\":%" PRIu64 ",\"timestamp\":\"%s\","
        "\"severity\":\"%s\",\"event\":\"%s\",\"pid\":%ld,\"details\":%s",
        sequence,
        timestamp,
        severity,
        escaped_event,
        pid,
        details);
}

void ac_jsonl_logger_emit(
    AcJsonlLogger *logger,
    const char *timestamp,
    const char *severity,
    const char *event,
    long pid,
    const char *details)
{
    AcSha256 hash;
    uint8_t next_chain[AC_SHA256_DIGEST_SIZE];
    char chain_hex[AC_SHA256_HEX_SIZE];
    char escaped_event[256];
    uint64_t sequence;
    int body_length;
    int line_length;

    if (logger == NULL || logger->body == NULL) {
        return;
    }
    if (timestamp == NULL) {
        timestamp = "";
    }
    if (severity == NULL) {
        severity = "info";
    }

    if (logger->file == NULL) {
        /* A failed rotation or a removed directory: try to resume. */
        (void)ac_jsonl_reopen(logger, "ab");
    }
    if (logger->max_bytes > 0 && !logger->rotating &&
        logger->bytes_written >= logger->max_bytes) {
        logger->rotating = true;
        if (ac_jsonl_rotate(logger)) {
            char marker[160];

            (void)snprintf(
                marker,
                sizeof(marker),
                "{\"reason\":\"size_limit\",\"max_bytes\":%" PRIu64
                ",\"generations\":%u}",
                logger->max_bytes,
                logger->generations);
            ac_jsonl_logger_emit(
                logger, timestamp, "info", "log_segment_opened", 0, marker);
        } else {
            ++logger->write_failures;
        }
        logger->rotating = false;
    }

    sequence = logger->sequence + 1u;
    (void)ac_json_escape(
        event != NULL ? event : "unknown", escaped_event, sizeof(escaped_event));

    body_length = ac_jsonl_format_body(
        logger,
        sequence,
        timestamp,
        severity,
        escaped_event,
        pid,
        details != NULL ? details : "{}");
    if (body_length < 0 || (size_t)body_length >= logger->body_capacity) {
        ++logger->truncated_lines;
        body_length = ac_jsonl_format_body(
            logger,
            sequence,
            timestamp,
            severity,
            escaped_event,
            pid,
            "{\"dropped\":true,\"reason\":\"details_too_large\"}");
        if (body_length < 0 || (size_t)body_length >= logger->body_capacity) {
            /* Unreachable with the minimum capacity; keep the sequence. */
            ++logger->write_failures;
            return;
        }
    }

    ac_sha256_init(&hash);
    ac_sha256_update(&hash, logger->chain, sizeof(logger->chain));
    ac_sha256_update(&hash, logger->body, (size_t)body_length);
    ac_sha256_final(&hash, next_chain);
    ac_sha256_to_hex(next_chain, chain_hex);

    line_length = snprintf(
        logger->line,
        logger->body_capacity + AC_JSONL_SUFFIX_CAPACITY,
        "%s,\"chain\":\"%s\"}",
        logger->body,
        chain_hex);
    if (line_length < 0 ||
        (size_t)line_length >= logger->body_capacity + AC_JSONL_SUFFIX_CAPACITY) {
        ++logger->write_failures;
        return;
    }

    logger->sequence = sequence;
    memcpy(logger->chain, next_chain, sizeof(logger->chain));
    ac_jsonl_write(logger, logger->line, (size_t)line_length);
}

void ac_jsonl_logger_close(AcJsonlLogger *logger)
{
    if (logger == NULL) {
        return;
    }
    if (logger->file != NULL) {
        (void)fclose(logger->file);
        logger->file = NULL;
    }
    free(logger->path);
    free(logger->body);
    free(logger->line);
    logger->path = NULL;
    logger->body = NULL;
    logger->line = NULL;
}
