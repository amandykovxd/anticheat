if(NOT DEFINED AC_EXECUTABLE OR NOT EXISTS "${AC_EXECUTABLE}")
    message(FATAL_ERROR "AC_EXECUTABLE must name the built macOS collector")
endif()
if(NOT DEFINED AC_PYTHON OR NOT DEFINED AC_VERIFY_LOG)
    message(FATAL_ERROR "AC_PYTHON and AC_VERIFY_LOG must be provided")
endif()
if(NOT DEFINED AC_WORKING_DIRECTORY)
    message(FATAL_ERROR "AC_WORKING_DIRECTORY must be provided")
endif()

# A tiny threshold forces several rotations during one self scan.
set(log_path "${AC_WORKING_DIRECTORY}/events.jsonl")
file(REMOVE_RECURSE "${AC_WORKING_DIRECTORY}")
file(MAKE_DIRECTORY "${AC_WORKING_DIRECTORY}")

execute_process(
    COMMAND
        "${AC_EXECUTABLE}"
        --self
        --once
        --quiet
        --log "${log_path}"
        --max-log-bytes 512
        --log-generations 64
    RESULT_VARIABLE collector_result
    OUTPUT_VARIABLE collector_stdout
    ERROR_VARIABLE collector_stderr
)
if(NOT collector_result EQUAL 0)
    message(FATAL_ERROR
        "macOS self scan exited with ${collector_result}: ${collector_stderr}")
endif()

# Oldest generation first, then the active file.
set(generation 1)
set(segments "")
while(EXISTS "${log_path}.${generation}")
    list(PREPEND segments "${log_path}.${generation}")
    math(EXPR generation "${generation} + 1")
endwhile()
list(LENGTH segments rotated_count)
if(rotated_count LESS 2)
    message(FATAL_ERROR "expected at least two rotated segments, found ${rotated_count}")
endif()
list(APPEND segments "${log_path}")

execute_process(
    COMMAND "${AC_PYTHON}" -I "${AC_VERIFY_LOG}" ${segments}
    RESULT_VARIABLE verify_result
    OUTPUT_VARIABLE verify_stdout
    ERROR_VARIABLE verify_stderr
)
if(NOT verify_result EQUAL 0)
    message(FATAL_ERROR
        "verify_log.py rejected the rotated generations:\n"
        "${verify_stdout}${verify_stderr}")
endif()

file(READ "${log_path}" active_content)
if(NOT active_content MATCHES "^{\"seq\":[0-9]+,[^\n]*\"event\":\"log_segment_opened\"[^\n]*\"reason\":\"size_limit\"")
    message(FATAL_ERROR "the active segment does not start with a rotation marker")
endif()
if(NOT active_content MATCHES
    "\"event\":\"agent_stopped\"[^\n]*\"log_write_failures\":0,\"log_truncated_lines\":0,")
    message(FATAL_ERROR "agent_stopped does not report zero log failures")
endif()

file(REMOVE_RECURSE "${AC_WORKING_DIRECTORY}")
