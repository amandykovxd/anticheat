# Fuzz targets, built only with -DAC_BUILD_FUZZERS=ON (see docs/testing.md,
# "Fuzzing"). ClusterFuzzLite builds the same harnesses with
# .clusterfuzzlite/build.sh.
#
# With Clang the targets link libFuzzer (-fsanitize=fuzzer). Other compilers,
# including Apple clang, which ships without libFuzzer, get standalone_main.c
# instead: a driver that replays files and random mutations of them under
# the sanitizers, without coverage guidance.

option(AC_FUZZ_STANDALONE
    "Link the fuzz targets with fuzz/standalone_main.c even when libFuzzer is available"
    OFF)
set(AC_FUZZ_SANITIZERS "address,undefined" CACHE STRING
    "Sanitizers for the fuzz targets; empty when CFLAGS already select them")
set(AC_FUZZ_ENGINE "-fsanitize=fuzzer" CACHE STRING
    "Link flags of the fuzzing engine (OSS-Fuzz passes $LIB_FUZZING_ENGINE)")

if(CMAKE_C_COMPILER_ID STREQUAL "Clang" AND NOT AC_FUZZ_STANDALONE)
    set(AC_FUZZ_LIBFUZZER ON)
    message(STATUS "Fuzz targets: libFuzzer (${AC_FUZZ_ENGINE})")
else()
    set(AC_FUZZ_LIBFUZZER OFF)
    message(STATUS
        "Fuzz targets: standalone replay driver (${CMAKE_C_COMPILER_ID} has no libFuzzer "
        "or AC_FUZZ_STANDALONE is ON)")
endif()

set(AC_FUZZ_COMPILE_OPTIONS -g -O1 -fno-omit-frame-pointer)
set(AC_FUZZ_LINK_OPTIONS)
if(AC_FUZZ_SANITIZERS)
    list(APPEND AC_FUZZ_COMPILE_OPTIONS
        "-fsanitize=${AC_FUZZ_SANITIZERS}" -fno-sanitize-recover=all)
    list(APPEND AC_FUZZ_LINK_OPTIONS "-fsanitize=${AC_FUZZ_SANITIZERS}")
endif()
if(AC_FUZZ_LIBFUZZER)
    list(APPEND AC_FUZZ_COMPILE_OPTIONS -fsanitize=fuzzer-no-link)
    separate_arguments(AC_FUZZ_ENGINE_FLAGS NATIVE_COMMAND "${AC_FUZZ_ENGINE}")
    list(APPEND AC_FUZZ_LINK_OPTIONS ${AC_FUZZ_ENGINE_FLAGS})
endif()

# The portable sources again, instrumented for fuzzing. ed25519_sign.c
# includes src/ed25519.c, so that file is not listed separately.
add_library(ac_fuzz_core STATIC
    ../src/attestation_response.c
    ../src/dedup.c
    ../src/jsonl_log.c
    ../src/manifest_envelope.c
    ../src/pe.c
    ../src/ranges.c
    ../src/schedule.c
    ../src/sha256.c
    ../src/text.c
    ed25519_sign.c
)
target_include_directories(ac_fuzz_core PUBLIC ../src .)
target_compile_features(ac_fuzz_core PUBLIC c_std_11)
target_compile_options(ac_fuzz_core PRIVATE ${AC_FUZZ_COMPILE_OPTIONS} -Wall -Wextra)

file(GLOB AC_FUZZ_HARNESSES CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/fuzz_*.c")
add_custom_target(fuzzers)
foreach(harness IN LISTS AC_FUZZ_HARNESSES)
    get_filename_component(target "${harness}" NAME_WE)
    if(AC_FUZZ_LIBFUZZER)
        add_executable(${target} "${harness}")
    else()
        add_executable(${target} "${harness}" standalone_main.c)
    endif()
    target_link_libraries(${target} PRIVATE ac_fuzz_core)
    target_compile_options(${target} PRIVATE ${AC_FUZZ_COMPILE_OPTIONS} -Wall -Wextra)
    target_link_options(${target} PRIVATE ${AC_FUZZ_LINK_OPTIONS})
    add_dependencies(fuzzers ${target})

    # Replay the seed corpus. Registered only in fuzzing builds, so the test
    # inventory of a default build is unchanged. The fuzz_pe seeds are the PE
    # images generated into the build tree (see the top-level CMakeLists.txt).
    set(corpus)
    if(target STREQUAL "fuzz_pe" AND TARGET ac_pe_fixtures)
        list(APPEND corpus "${AC_PE_FIXTURE_DIR}")
        add_dependencies(${target} ac_pe_fixtures)
    endif()
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/corpus/${target}")
        list(APPEND corpus "${CMAKE_CURRENT_SOURCE_DIR}/corpus/${target}")
    endif()
    if(BUILD_TESTING AND corpus)
        if(AC_FUZZ_LIBFUZZER)
            set(replay_arguments -runs=0)
        else()
            set(replay_arguments -runs=2000)
        endif()
        string(REGEX REPLACE "^fuzz_" "" short_name "${target}")
        add_test(
            NAME "fuzz.${short_name}"
            COMMAND ${target} ${replay_arguments} ${corpus}
        )
        set_tests_properties(
            "fuzz.${short_name}"
            PROPERTIES LABELS "fuzz" TIMEOUT 300
        )
    endif()
endforeach()
