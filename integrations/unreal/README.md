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

Copy `AnticheatTelemetry/` into your project's `Plugins/` folder and enable it.
Ship the signed release `anticheat.exe` with the game, by default at
`<ProjectDir>/Anticheat/anticheat.exe`, for example from your game module's
`Build.cs`:

```csharp
RuntimeDependencies.Add("$(ProjectDir)/Anticheat/anticheat.exe", StagedFileType.NonUFS);
```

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
later) but has not been compiled with Unreal Build Tool by the maintainers.
`tests/test_integrations.py` checks that every collector and shipper flag used
here exists in the real CLI.
