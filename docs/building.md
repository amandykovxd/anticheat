---
layout: default
title: Building
---

# Building

## Supported configurations

| Component | Architecture | Build requirement |
| --- | --- | --- |
| Kernel driver | x64 | Visual Studio 2022; WDK 26100 is restored from the pinned NuGet package |
| User-mode collector | x64, Win32 | Visual Studio 2022 and CMake 3.24+ |
| macOS user-mode collector | Apple Silicon, Intel | Xcode Command Line Tools and CMake 3.24+ |
| Linux procfs collector | x64, ARM64 | C11 compiler, procfs, and CMake 3.24+ |
| Portable core tests | Linux, macOS, Windows | C11 compiler and CMake |
| Transport, receiver, and watchdog supervisor | Linux, macOS, Windows | Python 3.10+ |
| Native watchdog service host | x64, Win32 | Visual Studio 2022 and CMake 3.24+ |
| Log verifier | Platform-independent | Python 3.10+ |

Use the x64 collector for x64 targets. A Win32 collector cannot enumerate all
modules of an x64 process.

The CI matrix builds and tests x64 and Win32 collectors, the x64 WDK driver,
and Release macOS and Linux collectors. The portable core and Linux collector
are additionally tested with AddressSanitizer and UndefinedBehaviorSanitizer.
See [Testing](testing.md) for the registered test cases.

## Windows user-mode collector

The checked-in presets provide reproducible Visual Studio 2022 x64 and Win32
build trees. Run the matching configure, Release build, and test presets from
the repository root:

```powershell
cmake --preset windows-x64
cmake --build --preset windows-x64-release
ctest --preset windows-x64-release
```

For a Win32 collector:

```powershell
cmake --preset windows-win32
cmake --build --preset windows-win32-release
ctest --preset windows-win32-release
```

Preset outputs are isolated by architecture:

```text
out\build\windows-x64\Release\anticheat.exe
out\build\windows-win32\Release\anticheat.exe
```

Direct CMake invocation remains supported for custom build directories and
integrator automation:

```powershell
cmake -S . -B build -A x64
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

The executable is generated at:

```text
build\Release\anticheat.exe
```

See the [CLI reference](cli.md) for running it.

## macOS collector

```bash
cmake --preset macos
cmake --build --preset macos-release
ctest --preset macos-release
cmake --install out/build/macos --prefix out/install/macos
./out/install/macos/bin/anticheat --pid 1234 --once --log anticheat-events.jsonl
```

A debug build for LLDB, the VS Code launch profile, and a fixture that
reproduces suspicious executable-region telemetry are described in
[macOS integration](macos-integration.md).

## Linux collector

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON
cmake --build build
ctest --test-dir build --output-on-failure
./build/anticheat --pid 1234 --once --log anticheat-events.jsonl
```

The Linux Audit input and its production setup are described in
[Linux integration](linux-integration.md).

## Kernel driver

Install Visual Studio 2022 with Desktop C++ support. `driver\packages.config`
pins the WDK and SDK packages at `10.0.26100.6584`; `driver\Directory.Build.props`
imports them, so a restored package set — not a locally installed kit — supplies
the build inputs used by CI. The build fails with an explicit error when the
packages are missing.

From a Developer Command Prompt:

```powershell
nuget restore driver\packages.config -PackagesDirectory driver\packages
msbuild driver\AcTelemetry.vcxproj `
  /p:Configuration=Release `
  /p:Platform=x64
```

Expected output:

```text
driver\x64\Release\AcTelemetry.sys
driver\x64\Release\AcTelemetry.pdb
```

The CI artifact is explicitly named `AcTelemetry-unsigned-x64`; it is a build
input, not a deployable production package. CI validates the staged INF with
the x64 `InfVerif.exe` supplied by the pinned SDK package using `/w /v`. The
artifact contains `AcTelemetry.sys`, `AcTelemetry.inf`, PDB symbols,
`InfVerif.txt`, and `SHA256SUMS`; the checksum file covers every other retained
file. Development systems must use a test-signed package and an isolated test
configuration. Production deployment requires a signed catalog and a driver
package accepted by the applicable Microsoft signing process.

### Signing, Driver Verifier, and HLK workflows

The manual `driver-submission` workflow runs only on a protected self-hosted
runner labelled `driver-signing`. It restores the WDK, builds the release
driver, runs Inf2Cat, signs the binary, catalog, and Partner Center submission
CAB with an EV certificate held in the runner certificate store, and retains
hash evidence. The resulting CAB is not deployable: submit it to Partner
Center, then validate the returned Microsoft-signed package with:

```powershell
.\tools\windows\Test-MicrosoftSignedDriver.ps1 `
  -PackageDirectory C:\release\partner-center-return `
  -EvidencePath C:\release\microsoft-signature-evidence.json
```

`driver-verifier` exposes separate `Enable`, post-reboot `Query`, and `Reset`
phases on a disposable self-hosted driver test VM. `hlk-qualification` runs an
integrator-supplied PDEF through `HlkExecutionEngine.exe` on an HLK Controller
and uploads the `.hlkx` package and digest evidence. These workflows require
protected environments and cannot run on GitHub-hosted workers.

Package contents and production requirements are listed in
[Driver integration](driver-integration.md#build-signing-and-packaging).

### Development installation

The repository includes `driver/AcTelemetry.inf` for package preparation.
During local driver development, an elevated terminal can register a
test-signed binary directly:

```powershell
sc.exe create AcTelemetry `
  type= kernel `
  start= demand `
  binPath= "C:\absolute\path\AcTelemetry.sys"

sc.exe start AcTelemetry
```

Remove the development service:

```powershell
sc.exe stop AcTelemetry
sc.exe delete AcTelemetry
```

Do not load unsigned or test-signed kernel code on production endpoints.
Validate the driver with Driver Verifier and WinDbg on a disposable test
system before deployment.

### Microsoft references

- [Download and install the WDK](https://learn.microsoft.com/windows-hardware/drivers/download-the-wdk)
- [Restore the WDK from NuGet](https://learn.microsoft.com/windows-hardware/drivers/install-the-wdk-using-nuget)
- [Build a driver with MSBuild](https://learn.microsoft.com/windows-hardware/drivers/develop/building-a-driver)
- [Driver package components](https://learn.microsoft.com/windows-hardware/drivers/install/components-of-a-driver-package)
- [Test-signing driver packages](https://learn.microsoft.com/windows-hardware/drivers/install/test-signing-driver-packages)
- [Attestation sign Windows drivers](https://learn.microsoft.com/windows-hardware/drivers/dashboard/code-signing-attestation)
- [Driver Verifier](https://learn.microsoft.com/windows-hardware/drivers/devtest/driver-verifier)
- [Windows Hardware Lab Kit](https://learn.microsoft.com/windows-hardware/test/hlk/)
- [HLK Automation Tool](https://learn.microsoft.com/windows-hardware/test/hlk/user/hlk-automation-tool)
