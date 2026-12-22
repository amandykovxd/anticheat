---
layout: default
title: Repository Layout
---

# Repository layout

```text
include/
  ac_driver_protocol.h    shared kernel/user ABI
driver/
  AcTelemetry.vcxproj     WDK x64 driver project
  AcTelemetry.inf         driver package metadata
  packages.config         pinned WDK and SDK package versions
  Directory.Build.props   imports the restored WDK and SDK packages
  src/driver.c            callbacks, device, IOCTLs, bounded queue
src/
  main.c                  Windows collector entry point and CLI
  macos_main.c            macOS libproc collector entry point
  linux_main.c            Linux procfs, ptrace, mapping, and uinput sensor
  watchdog_service.c      anticheat_watchdog_service.exe SCM host
  kernel_client.c         user-mode driver client
  process.c               target discovery and identity validation
  scanner.c               module and memory telemetry
  threat_sensor.c         posture, kernel-device, process, and overlay signals
  manifest.c              pinned or signed module and driver authorization manifest
  manifest.h              manifest parser and match contract
  manifest_envelope.c     portable ac-manifest-v2 signature, validity, and rollback checks
  authenticode.c          user-mode WinVerifyTrust checks for publisher entries
  ed25519.c               SHA-512 and Ed25519 signature verification
  attestation.c           nonce-bound collector self-measurement
  attestation_response.c  portable encoding of the attestation response
  schedule.c              randomized scan-interval scheduling
  integrity.c             PE section, import and export validation
  log.c                   JSONL output, rotation, integrity chain
  dedup.c                 bounded finding de-duplication
  pe.c                    bounds-checked PE parser and loader normalisation
  ranges.c                executable range index
  sha256.c                SHA-256 implementation
  text.c                  JSON escaping and fingerprints
tests/
  test_core.c                     Windows integration and ABI tests
  test_portable.c                 portable unit tests
  test_transport.py               remote anchoring and spool tests
  test_manifest_tool.py           manifest signing format and CLI tests
  test_windows_attested_manifest.py collector-to-receiver attestation test
  fixtures/manifest_entry_cases.txt  entry grammar cases shared by C and Python
  fixtures/attestation_response_cases.txt  response vectors shared by C and Python
  test_watchdog.py                watchdog identity, restart, and terminal-state tests
  test_verify_log.py              log-chain verifier robustness tests
  test_linux_suspicious_fixture.py Linux suspicious-mapping integration test
  test_linux_audit_fixture.py     Linux process_vm_readv/writev audit test
  test_macos_suspicious_fixture.py macOS anonymous executable-region test
tools/
  telemetry_shipper.py            bounded asynchronous delivery sidecar
  session_watchdog.py             process identity and liveness supervisor
  reference_receiver.py           authenticated anchor receiver
  correlation_rules.py            versioned audit-only server correlation
  transport_common.py             shared protocol and chain validation
  request_attestation_challenge.py one-time attestation challenge request
  manifest_tool.py                offline manifest key, sign, and verify tool
  verify_log.py                   log-chain verifier
  install_linux_audit_rules.sh    Linux Audit rule installer
  macos_suspicious_fixture.py     macOS anonymous R-X region fixture
  linux_suspicious_fixture.py     Linux suspicious-mapping fixture
  windows/
    Install-WatchdogService.ps1     register the watchdog SCM service
    Update-WatchdogService.ps1      update an installed watchdog service
    Uninstall-WatchdogService.ps1   remove the watchdog service
    Invoke-DriverVerifier.ps1       Driver Verifier enable/query/reset phases
    Invoke-HlkQualification.ps1     HLK PDEF execution and evidence upload
    New-DriverSubmission.ps1        sign and package the Partner Center CAB
    Test-MicrosoftSignedDriver.ps1  validate a Microsoft-signed return package
```

The game-engine examples and the example game backend are in
[`integrations/`](https://github.com/amandykovxd/anticheat/tree/main/integrations);
the fuzz targets are in `fuzz/` (see [Testing](testing.md#fuzzing)).
