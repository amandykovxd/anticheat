#!/bin/bash -eu
#
# Builds the fuzz targets in fuzz/ for ClusterFuzzLite (and OSS-Fuzz).
# base-builder provides $CC/$CXX, $CFLAGS/$CXXFLAGS with the sanitizer and
# -fsanitize=fuzzer-no-link, $LIB_FUZZING_ENGINE, $SRC, $WORK and $OUT.
#
# The compiler is invoked directly rather than through CMake, whose version
# in the image may be older than the project's minimum. Every fuzz/fuzz_*.c
# file becomes one target; fuzz/CMakeLists.txt builds the same set locally.

cd "$SRC/anticheat"

objects="$WORK/anticheat"
mkdir -p "$objects"

core=()
for source in \
    src/attestation_response.c \
    src/dedup.c \
    src/jsonl_log.c \
    src/manifest_envelope.c \
    src/pe.c \
    src/ranges.c \
    src/schedule.c \
    src/sha256.c \
    src/text.c \
    fuzz/ed25519_sign.c; do
    object="$objects/$(basename "${source%.c}").o"
    # shellcheck disable=SC2086 # CFLAGS is a list of flags.
    $CC $CFLAGS -std=gnu11 -Isrc -Ifuzz -c "$source" -o "$object"
    core+=("$object")
done

# The fuzz_pe seeds are generated PE images; no binary is checked in.
python3 tests/fixtures/pe/generate_pe_fixtures.py --out-dir "$WORK/corpus/fuzz_pe"

for harness in fuzz/fuzz_*.c; do
    name="$(basename "${harness%.c}")"
    # shellcheck disable=SC2086
    $CC $CFLAGS -std=gnu11 -Isrc -Ifuzz -c "$harness" -o "$objects/$name.o"
    # libFuzzer is C++, so link with the C++ driver.
    # shellcheck disable=SC2086
    $CXX $CXXFLAGS "$objects/$name.o" "${core[@]}" $LIB_FUZZING_ENGINE -o "$OUT/$name"

    for corpus in "fuzz/corpus/$name" "$WORK/corpus/$name"; do
        if [ -d "$corpus" ]; then
            zip -q -j "$OUT/${name}_seed_corpus.zip" "$corpus"/*
        fi
    done
done
