# macOS Integration

## Scope

The macOS collector is a user-mode telemetry component for Apple Silicon and
Intel Macs. It uses public `libproc` interfaces and does not install a kernel
extension, request a Mach task port, read target memory, modify the target, or
make enforcement decisions.

## Build

Requirements:

- macOS with Xcode Command Line Tools;
- CMake 3.24 or newer;
- a C11 compiler.

```bash
cmake --preset macos
cmake --build --preset macos-release
ctest --preset macos-release
cmake --install out/build/macos --prefix out/install/macos
```

The installed executable is `out/install/macos/bin/anticheat`.

## Debug build

For an LLDB build with debug symbols:

```bash
cmake --preset macos-debug
cmake --build --preset macos-debug
ctest --preset macos-debug
./out/build/macos-debug/anticheat --self --once
```

The checked-in VS Code launch profile uses the official `lldb-dap` extension
and starts a self-scan with valid arguments. Select
`macOS: collector self-scan (LLDB DAP)` in Run and Debug. Do not configure
Apple `lldb` as a `cppdbg` MI executable: current Apple LLDB does not implement
the removed `--interpreter=mi` interface.

## Runtime contract

```bash
./out/install/macos/bin/anticheat --pid <pid> --once --log events.jsonl
./out/install/macos/bin/anticheat --process <name> --interval-ms 5000
./out/install/macos/bin/anticheat --self --once --quiet
```

Log size options match the Windows collector
([log rotation](operations.md#log-rotation-and-verification)):

| Option | Description |
| --- | --- |
| `--max-log-bytes <n>` | Rotate the active log once it reaches `n` bytes, `0..1073741824`; `0` disables rotation. Default `33554432`. Alias `--log-max-bytes`. |
| `--log-generations <n>` | Keep `<log>.1` to `<log>.<n>`, `0..64`; `0` truncates instead. Default `5`. |

The collector records:

- executable path and process start time;
- executable virtual-memory region counts;
- anonymous executable mappings;
- writable and executable mappings;
- scan completion and target lifecycle.

The JSONL envelope and hash-chain format match the shared event schema.
macOS-specific records use `platform: "macos"` and
`metadata_api: "libproc"`.

## Reproduce suspicious executable-region telemetry

The repository includes a harmless macOS fixture that allocates one anonymous
`R-X` page, keeps it mapped, and never transfers execution to it. Run the
fixture in the first terminal:

```bash
python3 tools/macos_suspicious_fixture.py --mode rx --duration 300
```

Copy the reported `pid`, then scan that process from a second terminal:

```bash
./out/build/macos-debug/anticheat \
  --pid <fixture-pid> \
  --once \
  --quiet \
  --log suspicious-events.jsonl
python3 tools/verify_log.py suspicious-events.jsonl
jq -c 'select(.event == "executable_region_anomaly" or .event == "scan_completed")' \
  suspicious-events.jsonl
```

Expected telemetry includes a medium-severity `executable_region_anomaly`
with `anonymous:true`, followed by a complete scan summary with
`anonymous_executable` and `emitted` greater than zero. The fixture is also
executed by CTest as `macos.suspicious_executable_region`.

![macOS anonymous executable-region detection log](assets/macos-suspicious-detection.svg)

## Permissions and limitations

The implementation intentionally does not call `task_for_pid`. Metadata for
unrelated or protected processes may be unavailable because of process
ownership, System Integrity Protection, sandboxing, or privacy controls.
A failed metadata query is reported as an access failure; the collector does
not attempt to bypass platform policy.

The Windows `AcTelemetry.sys` driver, IOCTL protocol, `--kernel`, and
`--require-kernel` options are unavailable on macOS.
