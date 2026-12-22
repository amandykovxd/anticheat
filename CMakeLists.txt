cmake_minimum_required(VERSION 3.24)

project(anticheat_telemetry VERSION 0.7.0 LANGUAGES C)

function(ac_enable_warnings target)
    if(MSVC)
        target_compile_options(${target} PRIVATE /W4 /WX /permissive-)
    else()
        target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()
endfunction()

# Portable core: hashing, escaping, range index and event de-duplication.
# It has no Windows dependency so the logic can be built and tested anywhere.
add_library(anticheat_portable STATIC
    src/attestation_response.c
    src/dedup.c
    src/ed25519.c
    src/jsonl_log.c
    src/manifest_envelope.c
    src/pe.c
    src/ranges.c
    src/schedule.c
    src/sha256.c
    src/text.c
)
target_include_directories(anticheat_portable PUBLIC src)
target_compile_features(anticheat_portable PUBLIC c_std_11)
ac_enable_warnings(anticheat_portable)

include(CTest)
option(AC_BUILD_FUZZERS
    "Build the fuzz targets in fuzz/ (libFuzzer with Clang, a replay driver otherwise)"
    OFF)
if(BUILD_TESTING OR AC_BUILD_FUZZERS)
    find_package(Python3 COMPONENTS Interpreter)
endif()

# The PE images the portable tests read and the fuzz_pe seed corpus. No
# binary is checked in: tests/fixtures/pe/generate_pe_fixtures.py writes them
# into the build tree.
set(AC_PE_FIXTURE_DIR "${CMAKE_CURRENT_BINARY_DIR}/tests/fixtures/pe")
set(AC_PE_FIXTURE_IMAGES
    hostile_metadata_x64.bin
    mingw_x64_tls.bin
    msvc_x64_cfg_tls.bin
    msvc_x86_safeseh_hotpatch.bin
    pe64_imports_relocs_exports.bin
)
list(TRANSFORM AC_PE_FIXTURE_IMAGES PREPEND "${AC_PE_FIXTURE_DIR}/")
if(Python3_Interpreter_FOUND)
    add_custom_command(
        OUTPUT ${AC_PE_FIXTURE_IMAGES}
        COMMAND
            ${CMAKE_COMMAND} -E env PYTHONDONTWRITEBYTECODE=1
            ${Python3_EXECUTABLE}
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/pe/generate_pe_fixtures.py"
            --out-dir "${AC_PE_FIXTURE_DIR}"
        DEPENDS tests/fixtures/pe/generate_pe_fixtures.py
        COMMENT "Generating PE fixtures in ${AC_PE_FIXTURE_DIR}"
        VERBATIM
    )
    add_custom_target(ac_pe_fixtures DEPENDS ${AC_PE_FIXTURE_IMAGES})
elseif(BUILD_TESTING OR AC_BUILD_FUZZERS)
    message(WARNING
        "Python 3 not found: the PE fixtures are not generated, so the "
        "portable.pe_* fixture tests fail and fuzz_pe has no seed corpus")
endif()

if(BUILD_TESTING)
    add_executable(anticheat_portable_tests tests/test_portable.c)
    target_link_libraries(anticheat_portable_tests PRIVATE anticheat_portable)
    target_include_directories(anticheat_portable_tests PRIVATE tests/fixtures/pe)
    target_compile_definitions(anticheat_portable_tests PRIVATE
        AC_TEST_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}"
        AC_TEST_PE_FIXTURE_DIR="${AC_PE_FIXTURE_DIR}")
    if(TARGET ac_pe_fixtures)
        add_dependencies(anticheat_portable_tests ac_pe_fixtures)
    endif()
    ac_enable_warnings(anticheat_portable_tests)

    set(AC_PORTABLE_TEST_CASES
        sha256_vectors
        sha256_streaming
        json_escaping
        json_escaping_utf8
        fnv1a
        range_index
        range_index_merges_overlaps
        range_index_many_entries
        range_index_rejects_wraparound
        schedule_delay_bounds
        schedule_permutation
        schedule_singleton
        schedule_large_counts
        schedule_fair_windows
        dedup_suppresses_repeats
        dedup_zero_interval
        dedup_saturation
        pe_parse_valid
        pe_materialize_rebase
        pe_mask_imports
        pe_iat_slots
        pe_malformed_bounds
        pe_rejects_non_pe
        pe_relocation_bounds
        pe_metadata_msvc_x64
        pe_metadata_msvc_x86
        pe_metadata_mingw_tls
        pe_metadata_hostile
        pe_loader_slot_mask
        pe_materialize_range
        pe_find_difference
        pe_hotpatch_contract
        pe_loader_simulation
        sha512_vectors
        ed25519_rfc8032
        ed25519_malleability
        manifest_envelope_valid
        manifest_envelope_rotation
        manifest_envelope_tamper
        manifest_envelope_validity
        manifest_envelope_malformed
        manifest_envelope_attributes
        manifest_envelope_entry_grammar
        manifest_publisher_pattern
        manifest_publisher_signer
        jsonl_log_chain
        jsonl_log_placeholder
        jsonl_log_write_failure
        jsonl_log_rotation
        attestation_response_vectors
    )
    foreach(test_case IN LISTS AC_PORTABLE_TEST_CASES)
        add_test(
            NAME "portable.${test_case}"
            COMMAND anticheat_portable_tests "${test_case}"
        )
        set_tests_properties(
            "portable.${test_case}"
            PROPERTIES LABELS "portable" TIMEOUT 30
        )
    endforeach()

    if(Python3_Interpreter_FOUND)
        add_test(
            NAME transport.remote_anchoring
            COMMAND
                ${Python3_EXECUTABLE}
                -m unittest -v tests/test_transport.py
        )
        set_tests_properties(
            transport.remote_anchoring
            PROPERTIES
                LABELS "transport;integration"
                TIMEOUT 180
                WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
                ENVIRONMENT
                    "PYTHONDONTWRITEBYTECODE=1;PYTHONWARNINGS=error::ResourceWarning"
        )
        add_test(
            NAME portable.pe_fixtures_reproducible
            COMMAND
                ${Python3_EXECUTABLE}
                tests/fixtures/pe/generate_pe_fixtures.py --check
        )
        set_tests_properties(
            portable.pe_fixtures_reproducible
            PROPERTIES
                LABELS "portable"
                TIMEOUT 30
                WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
                ENVIRONMENT "PYTHONDONTWRITEBYTECODE=1"
        )
        add_test(
            NAME manifest.signing
            COMMAND
                ${Python3_EXECUTABLE}
                -m unittest -v tests/test_manifest_tool.py
        )
        set_tests_properties(
            manifest.signing
            PROPERTIES
                LABELS "manifest;operations"
                TIMEOUT 120
                WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
                ENVIRONMENT
                    "PYTHONDONTWRITEBYTECODE=1;PYTHONWARNINGS=error::ResourceWarning"
        )
        add_test(
            NAME operations.verify_log
            COMMAND
                ${Python3_EXECUTABLE}
                -m unittest -v tests/test_verify_log.py
        )
        set_tests_properties(
            operations.verify_log
            PROPERTIES
                LABELS "operations"
                TIMEOUT 60
                WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
                ENVIRONMENT
                    "PYTHONDONTWRITEBYTECODE=1;PYTHONWARNINGS=error::ResourceWarning"
        )
        add_test(
            NAME operations.docker_receiver
            COMMAND
                ${Python3_EXECUTABLE}
                -m unittest -v tests/test_docker_receiver.py
        )
        set_tests_properties(
            operations.docker_receiver
            PROPERTIES
                LABELS "operations"
                TIMEOUT 60
                WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
                ENVIRONMENT
                    "PYTHONDONTWRITEBYTECODE=1;PYTHONWARNINGS=error::ResourceWarning"
        )
        add_test(
            NAME integrations.engine_examples
            COMMAND
                ${Python3_EXECUTABLE}
                -m unittest -v tests/test_integrations.py
        )
        set_tests_properties(
            integrations.engine_examples
            PROPERTIES
                LABELS "integrations;integration"
                TIMEOUT 60
                WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
                ENVIRONMENT
                    "PYTHONDONTWRITEBYTECODE=1;PYTHONWARNINGS=error::ResourceWarning"
        )
        add_test(
            NAME operations.watchdog
            COMMAND
                ${Python3_EXECUTABLE}
                -m unittest -v tests/test_watchdog.py
        )
        set_tests_properties(
            operations.watchdog
            PROPERTIES
                LABELS "operations;integration"
                TIMEOUT 60
                WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
                ENVIRONMENT
                    "PYTHONDONTWRITEBYTECODE=1;PYTHONWARNINGS=error::ResourceWarning"
        )
    endif()
endif()

if(AC_BUILD_FUZZERS)
    add_subdirectory(fuzz)
endif()

install(
    PROGRAMS
        tools/reference_receiver.py
        tools/correlation_rules.py
        tools/manifest_tool.py
        tools/request_attestation_challenge.py
        tools/telemetry_shipper.py
        tools/session_watchdog.py
        tools/transport_common.py
        tools/verify_log.py
    DESTINATION tools
)
install(
    FILES
        docs/transport-integration.md
        docs/correlation-integration.md
        docs/watchdog-integration.md
    DESTINATION docs
)

if(APPLE)
    add_executable(anticheat src/macos_main.c)
    target_link_libraries(anticheat PRIVATE anticheat_portable)
    target_compile_features(anticheat PRIVATE c_std_11)
    ac_enable_warnings(anticheat)

    if(BUILD_TESTING)
        set(AC_MACOS_CLI_TEST_CASES version version_conflict help)
        foreach(test_case IN LISTS AC_MACOS_CLI_TEST_CASES)
            add_test(
                NAME "macos.cli.${test_case}"
                COMMAND
                    ${CMAKE_COMMAND}
                    "-DAC_CASE=${test_case}"
                    "-DAC_EXECUTABLE=$<TARGET_FILE:anticheat>"
                    "-DAC_EXPECTED_VERSION=${PROJECT_VERSION}"
                    "-DAC_WORKING_DIRECTORY=${CMAKE_CURRENT_BINARY_DIR}/macos-cli/${test_case}"
                    -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_cli.cmake"
            )
            set_tests_properties(
                "macos.cli.${test_case}"
                PROPERTIES LABELS "cli;macos" TIMEOUT 30
            )
        endforeach()

        add_test(
            NAME macos.live_self_scan
            COMMAND
                ${CMAKE_COMMAND}
                "-DAC_EXECUTABLE=$<TARGET_FILE:anticheat>"
                "-DAC_LOG_PATH=${CMAKE_CURRENT_BINARY_DIR}/macos-self-scan.jsonl"
                -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_macos_smoke.cmake"
        )
        set_tests_properties(
            macos.live_self_scan
            PROPERTIES LABELS "macos;integration" TIMEOUT 30
        )

        if(Python3_Interpreter_FOUND)
            add_test(
                NAME macos.suspicious_executable_region
                COMMAND
                    ${Python3_EXECUTABLE}
                    "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_macos_suspicious_fixture.py"
                    --collector $<TARGET_FILE:anticheat>
                    --fixture "${CMAKE_CURRENT_SOURCE_DIR}/tools/macos_suspicious_fixture.py"
            )
            set_tests_properties(
                macos.suspicious_executable_region
                PROPERTIES LABELS "macos;integration" TIMEOUT 30
            )

            add_test(
                NAME macos.log_rotation
                COMMAND
                    ${CMAKE_COMMAND}
                    "-DAC_EXECUTABLE=$<TARGET_FILE:anticheat>"
                    "-DAC_PYTHON=${Python3_EXECUTABLE}"
                    "-DAC_VERIFY_LOG=${CMAKE_CURRENT_SOURCE_DIR}/tools/verify_log.py"
                    "-DAC_WORKING_DIRECTORY=${CMAKE_CURRENT_BINARY_DIR}/macos-log-rotation"
                    -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_macos_log_rotation.cmake"
            )
            set_tests_properties(
                macos.log_rotation
                PROPERTIES LABELS "macos;integration" TIMEOUT 30
            )

            add_test(
                NAME macos.demo_end_to_end
                COMMAND
                    ${Python3_EXECUTABLE}
                    "${CMAKE_CURRENT_SOURCE_DIR}/tools/demo.py"
                    --collector $<TARGET_FILE:anticheat>
            )
            set_tests_properties(
                macos.demo_end_to_end
                PROPERTIES
                    LABELS "integration;demo"
                    TIMEOUT 60
                    ENVIRONMENT
                        "PYTHONDONTWRITEBYTECODE=1;PYTHONWARNINGS=error::ResourceWarning"
            )
        endif()
    endif()

    install(TARGETS anticheat RUNTIME DESTINATION bin)
    install(PROGRAMS tools/macos_suspicious_fixture.py DESTINATION tools)
    return()
endif()

if(UNIX AND NOT APPLE)
    add_executable(anticheat src/linux_main.c)
    target_link_libraries(anticheat PRIVATE anticheat_portable)
    target_compile_features(anticheat PRIVATE c_std_11)
    ac_enable_warnings(anticheat)

    if(BUILD_TESTING)
        add_test(NAME linux.cli.version COMMAND anticheat --version)
        set_tests_properties(
            linux.cli.version
            PROPERTIES PASS_REGULAR_EXPRESSION "collector_version=${PROJECT_VERSION}\n"
        )
        add_test(NAME linux.cli.help COMMAND anticheat --help)
        add_test(
            NAME linux.live_self_scan
            COMMAND anticheat --self --once --quiet
                --log ${CMAKE_CURRENT_BINARY_DIR}/linux-self-scan.jsonl
        )
        if(Python3_Interpreter_FOUND)
            add_test(
                NAME linux.suspicious_executable_mapping
                COMMAND
                    ${Python3_EXECUTABLE}
                    "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_linux_suspicious_fixture.py"
                    --collector $<TARGET_FILE:anticheat>
                    --fixture "${CMAKE_CURRENT_SOURCE_DIR}/tools/linux_suspicious_fixture.py"
            )
            set_tests_properties(
                linux.suspicious_executable_mapping
                PROPERTIES LABELS "linux;integration" TIMEOUT 30
            )
            add_test(
                NAME linux.process_vm_audit
                COMMAND
                    ${Python3_EXECUTABLE}
                    "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_linux_audit_fixture.py"
                    --collector $<TARGET_FILE:anticheat>
            )
            set_tests_properties(
                linux.process_vm_audit
                PROPERTIES LABELS "linux;integration;audit" TIMEOUT 90
            )
            add_test(
                NAME linux.demo_end_to_end
                COMMAND
                    ${Python3_EXECUTABLE}
                    "${CMAKE_CURRENT_SOURCE_DIR}/tools/demo.py"
                    --collector $<TARGET_FILE:anticheat>
            )
            set_tests_properties(
                linux.demo_end_to_end
                PROPERTIES
                    LABELS "integration;demo"
                    TIMEOUT 60
                    ENVIRONMENT
                        "PYTHONDONTWRITEBYTECODE=1;PYTHONWARNINGS=error::ResourceWarning"
            )
        endif()
        set_tests_properties(
            linux.cli.version linux.cli.help linux.live_self_scan
            PROPERTIES LABELS "linux" TIMEOUT 30
        )
    endif()

    install(TARGETS anticheat RUNTIME DESTINATION bin)
    install(
        PROGRAMS
            tools/linux_suspicious_fixture.py
            tools/install_linux_audit_rules.sh
        DESTINATION tools
    )
    return()
endif()

if(NOT WIN32)
    message(STATUS
        "Non-Windows host: building the portable core and its tests only. "
        "The sensor itself targets the Windows API and must be built on Windows.")
    return()
endif()

add_library(anticheat_core STATIC
    src/attestation.c
    src/authenticode.c
    src/integrity.c
    src/kernel_client.c
    src/log.c
    src/manifest.c
    src/process.c
    src/scanner.c
    src/threat_sensor.c
)
target_include_directories(anticheat_core PUBLIC src include)
target_link_libraries(anticheat_core PUBLIC
    anticheat_portable bcrypt advapi32 crypt32 psapi user32 wintrust)
target_compile_definitions(anticheat_core PUBLIC
    UNICODE
    _UNICODE
    WIN32_LEAN_AND_MEAN
    NOMINMAX
    _CRT_SECURE_NO_WARNINGS
    _WIN32_WINNT=0x0601
)
ac_enable_warnings(anticheat_core)

add_executable(anticheat src/main.c)
target_link_libraries(anticheat PRIVATE anticheat_core)
if(MINGW)
    target_link_options(anticheat PRIVATE -municode)
endif()
ac_enable_warnings(anticheat)

add_executable(anticheat_watchdog_service src/watchdog_service.c)
target_compile_definitions(anticheat_watchdog_service PRIVATE
    UNICODE
    _UNICODE
    WIN32_LEAN_AND_MEAN
    NOMINMAX
    _CRT_SECURE_NO_WARNINGS
    _WIN32_WINNT=0x0601
)
target_link_libraries(anticheat_watchdog_service PRIVATE advapi32)
if(MINGW)
    target_link_options(anticheat_watchdog_service PRIVATE -municode)
endif()
ac_enable_warnings(anticheat_watchdog_service)

if(BUILD_TESTING)
    add_executable(anticheat_tests tests/test_core.c)
    target_link_libraries(anticheat_tests PRIVATE anticheat_core)
    ac_enable_warnings(anticheat_tests)
    if(MSVC)
        # The integrity tests patch this executable's own hot-patch padding,
        # CFG function table and guard check pointer, so it must have them:
        # /FUNCTIONPADMIN reserves padding before every function (x86 also
        # needs /hotpatch for the 2-byte entry instruction) and /guard:cf
        # emits the CFG tables and guard slots.
        target_compile_options(anticheat_tests PRIVATE /guard:cf)
        target_link_options(anticheat_tests PRIVATE /FUNCTIONPADMIN /GUARD:CF)
        if(CMAKE_SIZEOF_VOID_P EQUAL 4)
            target_compile_options(anticheat_tests PRIVATE /hotpatch)
        endif()
    endif()

    set(AC_CORE_TEST_CASES
        path_boundaries
        allow_roots
        module_list_and_ranges
        parent_directory
        image_name_matching
        wide_to_utf8
        log_chain
        log_rotation
        log_rotation_rename_failure
        policy_defaults
        least_privilege_process_access
        self_scan
        integrity_clean_process
        integrity_patched_text
        integrity_module_identity
        integrity_budget_gap
        integrity_hotpatch_classified
        integrity_control_table_modified
        integrity_guard_slot_hook
        driver_protocol_session
        kernel_sequence_gap
        kernel_drop_counter
        kernel_session_abandoned
        kernel_registration_reason
        kernel_user_correlation
        kernel_thread_correlation
        kernel_thread_exited_early
        kernel_thread_tid_reused
        attestation_current_image
        attestation_nonce_binding
        attestation_invalid
        attestation_manifest
        attestation_tampered_byte
        dispatch_watch_pointer
        dispatch_watch_vtable
        dispatch_watch_invalid
        manifest_pinned_load
        manifest_wrong_pin
        manifest_duplicate
        manifest_signed_load
        manifest_signed_rejections
        manifest_integrity_violation
        manifest_size_path
        manifest_integrity_size_path
        manifest_publisher_entries
        manifest_publisher_unsigned
        manifest_publisher_catalog
        threat_process_indicators
        threat_device_indicators
        threat_posture_classification
        runtime_kernel_posture
        threat_overlay_classification
    )
    foreach(test_case IN LISTS AC_CORE_TEST_CASES)
        add_test(
            NAME "core.${test_case}"
            COMMAND anticheat_tests "${test_case}"
        )
        # A case that cannot run on the host (for example one that needs a
        # catalog-signed system DLL) exits with 77 and is reported as skipped.
        set_tests_properties(
            "core.${test_case}"
            PROPERTIES LABELS "core;windows" TIMEOUT 90 SKIP_RETURN_CODE 77
        )
    endforeach()

    set(AC_CLI_TEST_CASES version version_conflict help)
    foreach(test_case IN LISTS AC_CLI_TEST_CASES)
        add_test(
            NAME "cli.${test_case}"
            COMMAND
                ${CMAKE_COMMAND}
                "-DAC_CASE=${test_case}"
                "-DAC_EXECUTABLE=$<TARGET_FILE:anticheat>"
                "-DAC_EXPECTED_VERSION=${PROJECT_VERSION}"
                "-DAC_WORKING_DIRECTORY=${CMAKE_CURRENT_BINARY_DIR}/cli-contract/${test_case}"
                -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_cli.cmake"
        )
        set_tests_properties(
            "cli.${test_case}"
            PROPERTIES LABELS "cli;windows" TIMEOUT 30
        )
    endforeach()

    if(Python3_Interpreter_FOUND)
        add_test(
            NAME windows.attested_manifest
            COMMAND
                ${Python3_EXECUTABLE}
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_windows_attested_manifest.py"
                --collector $<TARGET_FILE:anticheat>
                --pointer-bytes ${CMAKE_SIZEOF_VOID_P}
        )
        set_tests_properties(
            windows.attested_manifest
            PROPERTIES
                LABELS "windows;integration"
                TIMEOUT 120
                ENVIRONMENT
                    "PYTHONDONTWRITEBYTECODE=1;PYTHONWARNINGS=error::ResourceWarning"
        )
    endif()
endif()

install(TARGETS anticheat anticheat_watchdog_service RUNTIME DESTINATION bin)
install(
    PROGRAMS
        tools/windows/Install-WatchdogService.ps1
        tools/windows/Update-WatchdogService.ps1
        tools/windows/Uninstall-WatchdogService.ps1
    DESTINATION tools/windows
)
