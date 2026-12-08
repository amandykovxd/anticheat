/*
 * Minimal driver for compilers without libFuzzer (Apple clang, GCC, MSVC).
 * It replays files and directories given on the command line through
 * LLVMFuzzerTestOneInput, then runs random mutations of them:
 *
 *   fuzz_pe [-runs=N] [-seed=S] [-max_len=L] <file-or-directory>...
 *
 * Build it with -fsanitize=address,undefined to get the same memory checks
 * as a libFuzzer run, without coverage guidance. Use the libFuzzer build for
 * real fuzzing; this one is for smoke tests and reproducing crashes.
 */

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#if defined(_MSC_VER) && !defined(_CRT_SECURE_NO_WARNINGS)
#define _CRT_SECURE_NO_WARNINGS
#endif

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32)
#include <dirent.h>
#include <sys/stat.h>
#endif

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

typedef struct AcSeed {
    uint8_t *data;
    size_t size;
} AcSeed;

static AcSeed *g_seeds = NULL;
static size_t g_seed_count = 0;
static size_t g_seed_capacity = 0;

static int ac_run_file(const char *path)
{
    FILE *file = fopen(path, "rb");
    uint8_t *data = NULL;
    size_t size = 0;
    size_t capacity = 0;

    if (file == NULL) {
        fprintf(stderr, "cannot open %s\n", path);
        return 1;
    }
    for (;;) {
        size_t got;

        if (size == capacity) {
            uint8_t *grown;

            capacity = capacity == 0 ? 4096u : capacity * 2u;
            grown = (uint8_t *)realloc(data, capacity);
            if (grown == NULL) {
                free(data);
                fclose(file);
                return 1;
            }
            data = grown;
        }
        got = fread(data + size, 1, capacity - size, file);
        size += got;
        if (got == 0) {
            break;
        }
    }
    fclose(file);

    fprintf(stderr, "Running: %s (%zu bytes)\n", path, size);
    (void)LLVMFuzzerTestOneInput(data, size);

    if (g_seed_count == g_seed_capacity) {
        const size_t next = g_seed_capacity == 0 ? 16u : g_seed_capacity * 2u;
        AcSeed *grown = (AcSeed *)realloc(g_seeds, next * sizeof(AcSeed));

        if (grown == NULL) {
            free(data);
            return 1;
        }
        g_seeds = grown;
        g_seed_capacity = next;
    }
    g_seeds[g_seed_count].data = data;
    g_seeds[g_seed_count].size = size;
    ++g_seed_count;
    return 0;
}

static int ac_run_path(const char *path)
{
#if !defined(_WIN32)
    struct stat info;

    if (stat(path, &info) == 0 && S_ISDIR(info.st_mode)) {
        DIR *directory = opendir(path);
        struct dirent *entry;
        int failures = 0;

        if (directory == NULL) {
            fprintf(stderr, "cannot open %s\n", path);
            return 1;
        }
        while ((entry = readdir(directory)) != NULL) {
            char child[4096];

            if (entry->d_name[0] == '.') {
                continue;
            }
            (void)snprintf(child, sizeof(child), "%s/%s", path, entry->d_name);
            failures += ac_run_path(child);
        }
        closedir(directory);
        return failures;
    }
#endif
    return ac_run_file(path);
}

/* xorshift64*: deterministic for a given -seed, so failures reproduce. */
static uint64_t ac_next(uint64_t *state)
{
    uint64_t x = *state;

    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *state = x;
    return x * 0x2545f4914f6cdd1dull;
}

static void ac_mutate_runs(unsigned long runs, uint64_t seed, size_t max_length)
{
    uint8_t *buffer = (uint8_t *)malloc(max_length == 0 ? 1u : max_length);
    uint64_t state = seed == 0 ? 0x9e3779b97f4a7c15ull : seed;
    unsigned long run;

    if (buffer == NULL) {
        return;
    }
    for (run = 0; run < runs; ++run) {
        size_t size;
        size_t edits;
        size_t edit;

        if (g_seed_count != 0 && ac_next(&state) % 8u != 0) {
            const AcSeed *base = &g_seeds[ac_next(&state) % g_seed_count];

            size = base->size < max_length ? base->size : max_length;
            if (size != 0) {
                memcpy(buffer, base->data, size);
            }
        } else {
            size = max_length == 0 ? 0 : (size_t)(ac_next(&state) % (max_length + 1u));
            for (edit = 0; edit < size; ++edit) {
                buffer[edit] = (uint8_t)ac_next(&state);
            }
        }

        edits = 1u + (size_t)(ac_next(&state) % 8u);
        for (edit = 0; edit < edits; ++edit) {
            const uint64_t choice = ac_next(&state);

            switch (choice % 4u) {
                case 0: /* flip a bit */
                    if (size != 0) {
                        buffer[(choice >> 8) % size] ^= (uint8_t)(1u << ((choice >> 4) & 7u));
                    }
                    break;
                case 1: /* overwrite a byte with an interesting value */
                    if (size != 0) {
                        static const uint8_t values[] = {0, 1, 0x7f, 0x80, 0xff, '\n', ' ', '0'};
                        buffer[(choice >> 8) % size] = values[(choice >> 4) % sizeof(values)];
                    }
                    break;
                case 2: /* truncate */
                    if (size != 0) {
                        size = (size_t)((choice >> 8) % size);
                    }
                    break;
                default: /* insert a random byte */
                    if (size < max_length) {
                        const size_t position = size == 0 ? 0 : (size_t)((choice >> 8) % (size + 1u));
                        memmove(buffer + position + 1, buffer + position, size - position);
                        buffer[position] = (uint8_t)(choice >> 16);
                        ++size;
                    }
                    break;
            }
        }
        (void)LLVMFuzzerTestOneInput(buffer, size);
    }
    free(buffer);
    fprintf(stderr, "Done %lu mutated runs (seed %llu)\n", runs, (unsigned long long)seed);
}

int main(int argc, char **argv)
{
    unsigned long runs = 0;
    uint64_t seed = 1;
    size_t max_length = 4096;
    int failures = 0;
    int index;

    for (index = 1; index < argc; ++index) {
        if (strncmp(argv[index], "-runs=", 6) == 0) {
            runs = strtoul(argv[index] + 6, NULL, 10);
        } else if (strncmp(argv[index], "-seed=", 6) == 0) {
            seed = (uint64_t)strtoull(argv[index] + 6, NULL, 10);
        } else if (strncmp(argv[index], "-max_len=", 9) == 0) {
            max_length = (size_t)strtoul(argv[index] + 9, NULL, 10);
        } else if (argv[index][0] == '-') {
            /* Ignore other libFuzzer flags so command lines stay portable. */
        } else {
            failures += ac_run_path(argv[index]);
        }
    }
    if (runs != 0) {
        ac_mutate_runs(runs, seed, max_length);
    }
    for (index = 0; (size_t)index < g_seed_count; ++index) {
        free(g_seeds[index].data);
    }
    free(g_seeds);
    fprintf(stderr, "Executed %zu inputs\n", g_seed_count);
    return failures == 0 ? 0 : 1;
}
