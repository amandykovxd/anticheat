# Unity example: collector sidecar

> **Example, not a production SDK.** Read [the integration model](../README.md)
> first: this package runs inside the game process, which a cheater controls.

On a Windows standalone player, `AnticheatTelemetryClient`:

1. takes the launch ticket that **your game backend** obtained from the receiver
   (see [`../backend`](../backend/));
2. starts `anticheat.exe --pid <this process> --log <persistentDataPath>/anticheat/events.jsonl
   --quiet --interval-ms 5000 --attestation-challenge … --attestation-nonce …
   --attestation-session … --require-attestation` (plus `--kernel` /
   `--require-kernel` if you choose);
3. optionally starts `telemetry_shipper.py` for the same log;
4. polls the sidecar twice a second and raises `StatusChanged`,
   `CollectorExited(code, description)` and, for display only,
   `CollectorEventLogged` with each new local log record.

It does not P/Invoke into the driver, open the driver, or take any action
against the player. In the editor and on every other platform it is a no-op
whose `Status` is `Unsupported` (`#if UNITY_STANDALONE_WIN && !UNITY_EDITOR`).

## Install

Unity 2021.3 or later. In *Window > Package Manager > + > Add package from git
URL*:

```text
https://github.com/amandykovxd/anticheat.git?path=/integrations/unity
```

or copy this folder into your project's `Packages/` directory.

Ship the signed release `anticheat.exe` next to your player, for example
`<Game>/Anticheat/anticheat.exe` (the default `collectorPath`, relative to the
folder that holds `<Game>.exe`).

## Use

```csharp
using AnticheatTelemetry;
using UnityEngine;

public class MatchBootstrap : MonoBehaviour
{
    // ticketJson comes from your own backend, after the player has logged in:
    // {"collector_id":"…","challenge_id":"…","nonce":"…","session_id":"…","expires_at_ms":…}
    public void OnTicketReceived(string ticketJson)
    {
        var telemetry = AnticheatTelemetryClient.Instance;
        telemetry.StatusChanged += status => Debug.Log($"anticheat: {status}");
        telemetry.CollectorExited += (code, why) => Debug.LogWarning($"anticheat exited {code}: {why}");
        telemetry.StartSession(LaunchTicket.FromJson(ticketJson));
    }
}
```

Start the session as soon as you have the ticket: the nonce is single-use and
expires after the receiver's `--attestation-ttl-ms` (five minutes by default).

## What the client must not do

- Do not decide anything from `CollectorEventLogged` or `Status`. A modified
  client can fake both. Your server reads the receiver
  (`GET /v1/sessions/{session_id}`) and applies your policy.
- Do not compile tokens into the build. The optional shipper reads
  `AC_RECEIVER_TOKEN` from the environment the game inherits from its launcher.
  For complete delivery after the game exits, run the shipper from your
  launcher or the [watchdog service](../../docs/watchdog-integration.md)
  instead of from the game.

## Not verified

This code was written against the Unity scripting API but has not been
compiled or run in Unity by the maintainers. `System.Diagnostics.Process` is
available in Windows standalone players on Mono; check it under IL2CPP for your
Unity version. `tests/test_integrations.py` checks that every collector and
shipper flag used here exists in the real CLI.
