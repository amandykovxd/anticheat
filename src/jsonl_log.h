#ifndef AC_JSONL_LOG_H
#define AC_JSONL_LOG_H

/*
 * Hash-chained JSON Lines writer shared by the Linux and macOS collectors.
 *
 * It mirrors the Windows logger in log.c: every record keeps its sequence
 * number (an oversized record becomes a "details_too_large" placeholder),
 * write failures and placeholders are counted, and the active file is rotated
 * to <path>.1 .. <path>.<generations> once it reaches max_bytes, with the
 * sequence and hash chain continuing into the new segment.
 *
 * The caller supplies the chain seed and the timestamp text, so the module
 * needs only ISO C stdio and stays testable on every platform.
 */

#include "sha256.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/* Room for "YYYY-MM-DDTHH:MM:SS.mmmZ" and a terminator. */
#define AC_JSONL_TIMESTAMP_SIZE 32u
/* Generations retained by default and the upper bound accepted on the CLI. */
#define AC_JSONL_DEFAULT_GENERATIONS 5u
#define AC_JSONL_MAX_GENERATIONS 64u
/* Default and upper bound of the rotation threshold, as on Windows. */
#define AC_JSONL_DEFAULT_MAX_BYTES (32ull * 1024ull * 1024ull)
#define AC_JSONL_MAX_MAX_BYTES (1024ull * 1024ull * 1024ull)

typedef struct AcJsonlLogger {
    FILE *file;
    char *path;
    char *body;
    char *line;
    size_t body_capacity;
    uint64_t sequence;
    uint64_t bytes_written;
    uint64_t max_bytes;
    unsigned int generations;
    uint64_t truncated_lines;
    uint64_t write_failures;
    bool mirror;
    bool rotating;
    uint8_t chain[AC_SHA256_DIGEST_SIZE];
} AcJsonlLogger;

/*
 * Opens path for appending. body_capacity bounds one record before its chain
 * suffix; max_bytes == 0 disables rotation; generations == 0 truncates the
 * active file instead of keeping rotated copies. No record is written.
 */
bool ac_jsonl_logger_open(
    AcJsonlLogger *logger,
    const char *path,
    size_t body_capacity,
    uint64_t max_bytes,
    unsigned int generations,
    bool mirror,
    const uint8_t seed[AC_SHA256_DIGEST_SIZE]);

/*
 * Appends one record. severity must be a JSON-safe literal; event is escaped;
 * details must be a JSON value or NULL for {}.
 */
void ac_jsonl_logger_emit(
    AcJsonlLogger *logger,
    const char *timestamp,
    const char *severity,
    const char *event,
    long pid,
    const char *details);

void ac_jsonl_logger_close(AcJsonlLogger *logger);

#endif
