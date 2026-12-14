---
layout: default
title: Linux Integration
---

# Linux integration

## Scope

The Linux target combines procfs inventory with an optional Linux Audit input.
It inventories executable mappings, `TracerPid`, foreign file descriptors
referring to `/proc/<target>/mem`, and processes holding `/dev/uinput`.
Audit records tagged `anticheat_process_vm` identify successful and attempted
`process_vm_readv` or `process_vm_writev` calls whose first argument is the
protected PID.

## Build and run

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON
cmake --build build
ctest --test-dir build --output-on-failure
./build/anticheat --pid 1234 --once --log anticheat-events.jsonl
```

`--max-log-bytes` and `--log-generations` rotate the log as described in
[Operations](operations.md#log-rotation-and-verification).

## Linux Audit

Install the audit rules and require the source in production:

```bash
sudo ./tools/install_linux_audit_rules.sh
sudo ./build/anticheat --pid 1234 \
  --audit-log /var/log/audit/audit.log \
  --require-kernel-audit \
  --log /var/log/anticheat/events.jsonl
```

The collector exits with code `6` when `--require-kernel-audit` is set and the
stream cannot be opened. Without the flag it emits
`linux_kernel_audit_unavailable`; the backend must treat that record as a
coverage gap. Audit records remain local-kernel evidence and are not reliable
against a kernel attacker able to alter audit itself.

The collector starts reading at the end of the audit log, so records written
before it started are not reported. A record is parsed only once its newline
has arrived. When the log is renamed and recreated, the old file is read to
its end before the new one is read from its first byte; when it is truncated
in place (copytruncate), reading restarts at offset 0. Files are identified by
`(st_dev, st_ino)`. Both cases emit `linux_kernel_audit_rotated`, because
records can still be missed if the log rotates more than once between two
scans or if a copytruncate copy is taken after the last scan.

## Suspicious-mapping demo

`tools/demo.py` runs the collector against a harmless fixture on Linux too;
the finding there is `linux_suspicious_executable_mapping`.
