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

Unity 2021.3 or later.

**From a release (recommended).** Download `anticheat-unity-package.tgz` (and
its `.sigstore.json`) from a release after v0.5.0, check it with cosign, and
add it with *Window > Package Manager > + > Add package from tarball…* (see
the [indie quickstart](../../docs/indie-quickstart.md)). The tarball uses the
`npm pack` layout:

```text
package/
  package.json, README.md, Runtime/..., Editor/...   (with their .meta files)
  Collector~/windows-x64/anticheat.exe               x64 collector
  Collector~/windows-x64/attestation-digest.txt      its identity for --trusted-collector
  Collector~/windows-x64/tools/telemetry_shipper.py, tools/transport_common.py
```

`anticheat-unity-package.zip` holds the same files under
`io.github.amandykovxd.anticheat-telemetry/`, to extract into `Packages/` as
an embedded package. Unity does not import folders whose name ends in `~`, so
the collector is not treated as an asset.

**How the exe reaches the player.** A package cannot ship `StreamingAssets`
and Unity does not copy arbitrary package files into a build, so the editor
script `Editor/CopyCollectorIntoPlayer.cs` (an `IPostprocessBuildWithReport`)
copies `Collector~/windows-x64/` to
`<Game>_Data/StreamingAssets/AnticheatTelemetry/` after every *Windows,
x86_64* player build. `AnticheatTelemetryClient` resolves relative paths
against `Application.streamingAssetsPath`, and its default `collectorPath` is
`AnticheatTelemetry/anticheat.exe`. In the editor nothing runs (see above);
the copy happens only in builds. 32-bit Windows players get a warning and no
collector.

**By git URL.** In *Add package from git URL*, pin a release tag that
contains `integrations/unity` (releases after v0.5.0):

```text
https://github.com/amandykovxd/anticheat.git?path=/integrations/unity#vX.Y.Z
```

`package.json` is valid for this (lowercase reverse-domain `name`, SemVer
`version`, `"unity": "2021.3"`, a `.meta` for every file and folder; CI checks
it). The repository does not contain `anticheat.exe`, so a git install has no
collector: put the verified release `anticheat.exe` in
`Assets/StreamingAssets/AnticheatTelemetry/` yourself (Unity copies that
folder into the player, and the build step leaves it alone). The version shown
in the Package Manager is the example's own (`0.1.0`), not the release tag;
the release tarball is stamped with the release version.

**Override.** Set `collectorPath` to an absolute path.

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
Unity version. The build step has not been run in a real player build, and
the package has not been installed in Unity by git URL or tarball.
`tests/test_integrations.py` checks that every collector and shipper flag used
here exists in the real CLI, that the code looks for the collector where
`tools/package_engine_integrations.py` puts it, and the `package.json` and
`.meta` rules above; CI builds both Unity packages from every Windows x64
build.
