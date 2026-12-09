# Unreal Engine 5 example: collector sidecar

> **Example, not a production SDK.** Read [the integration model](../README.md)
> first: this plugin runs inside the game process, which a cheater controls.

`UAnticheatTelemetrySubsystem` (a `UGameInstanceSubsystem`), in a packaged
Windows game:

1. takes the launch ticket that **your game backend** obtained from the receiver
   (see [`../backend`](../backend/));
2. starts `anticheat.exe` with `FPlatformProcess::CreateProc`: `--pid <this
   process> --log <Saved>/Anticheat/events.jsonl --quiet --interval-ms 5000
   --attestation-challenge … --attestation-nonce … --attestation-session …
   --require-attestation` (plus `--kernel` / `--require-kernel` for
   `EAnticheatKernelMode::IfAvailable` / `Required`);
3. optionally starts `telemetry_shipper.py` for the same log;
4. polls the sidecar on the core ticker twice a second and broadcasts
   `OnStatusChanged`, `OnCollectorExited(ExitCode, Description)` and, for
   display only, `OnCollectorEvent(EventName, Severity, RawLine)`.

In editor builds and on other platforms `StartSession` returns `false` and the
status is `Unsupported` (`PLATFORM_WINDOWS && !WITH_EDITOR`).

## Install

**From a release (recommended).** Download `anticheat-unreal-plugin.zip`
(and its `.sigstore.json`) from a release after v0.5.0, check it with cosign,
and extract it into your project's `Plugins/` folder. The
[indie quickstart](../../docs/indie-quickstart.md) has the commands. The zip
contains this plugin plus, from the same tagged build:

```text
AnticheatTelemetry/
  AnticheatTelemetry.uplugin
  Source/AnticheatTelemetry/...                       the plugin (compiled with your project)
  Source/ThirdParty/AnticheatTelemetry/Win64/
    anticheat.exe                                     x64 collector
    attestation-digest.txt                            its identity for --trusted-collector
    tools/telemetry_shipper.py, tools/transport_common.py
```

The plugin ships as source, so the project must be a C++ project.
`AnticheatTelemetry.Build.cs` adds the bundled exe and shipper scripts as
`RuntimeDependencies` (`StagedFileType.NonUFS`), so packaging a Win64 game
stages them as loose files, and the subsystem finds them at run time through
`IPluginManager::Get().FindPlugin("AnticheatTelemetry")->GetBaseDir()`
(`UAnticheatTelemetrySubsystem::GetBundledDirectory()`). They live under
`Source/` rather than `Binaries/` so that deleting `Binaries/` or the usual
Unreal `.gitignore` rule for `Plugins/*/Binaries/*` does not drop them.

**From this repository.** Copy `AnticheatTelemetry/` into `Plugins/` and put
the signed release `anticheat.exe` (and, if you use it, the shipper) at
`Source/ThirdParty/AnticheatTelemetry/Win64/` yourself. Without it, the build
prints a warning and `StartSession` fails with "collector not found".

**Override.** Set `FAnticheatTelemetryConfig::CollectorPath` (and
`ShipperScript`) to use files elsewhere; relative paths resolve against
`FPaths::ProjectDir()`, and staging them is then up to you.

## Use

```cpp
#include "AnticheatTelemetrySubsystem.h"

// TicketJson comes from your own backend, after the player has logged in.
void UMyGameInstance::OnTicketReceived(const FString& TicketJson)
{
    FAnticheatLaunchTicket Ticket;
    if (!FAnticheatLaunchTicket::FromJson(TicketJson, Ticket))
    {
        return; // tell your backend; do not retry with a made-up ticket
    }
    UAnticheatTelemetrySubsystem* Telemetry = GetSubsystem<UAnticheatTelemetrySubsystem>();
    Telemetry->OnCollectorExited.AddDynamic(this, &UMyGameInstance::HandleCollectorExited);
    Telemetry->StartSession(Ticket, FAnticheatTelemetryConfig());
}
```

`StartSession` and the delegates are also exposed to Blueprints. Start the
session as soon as you have the ticket: the nonce is single-use and expires
after the receiver's `--attestation-ttl-ms` (five minutes by default).

## What the client must not do

- Do not decide anything from the delegates. A modified client can fake them.
  Your server reads the receiver (`GET /v1/sessions/{session_id}`) and applies
  your policy.
- Do not put tokens in the package. The optional shipper reads
  `AC_RECEIVER_TOKEN` from the environment the game inherits from its launcher.

## Not verified

This plugin was written against the UE 5 API (`FTSTicker` needs UE 5.0 or
later) but has not been compiled with Unreal Build Tool by the maintainers,
and the staging of the bundled exe by `RuntimeDependencies` has not been
checked in a packaged game. `tests/test_integrations.py` checks that every
collector and shipper flag used here exists in the real CLI, and that the
plugin code and `Build.cs` look for the collector where
`tools/package_engine_integrations.py` puts it; CI builds the plugin zip from
every Windows x64 build.
