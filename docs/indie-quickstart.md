---
layout: default
title: Indie Quickstart
---

# From zero to verified telemetry in your game in ~15 minutes

This walkthrough takes a Windows build of your Unreal, Unity or Godot game
from nothing to a telemetry session that your own backend reports as
`verified`: the signed collector watched your game process, proved which
release it is to your receiver with a one-time nonce, and its hash-chained log
arrived intact. Everything runs on one Windows PC with plaintext HTTP on
loopback; the [production checklist](#going-to-production) at the end lists
what changes before real players see it.

Unreal comes first, then [Unity](#unity) and [Godot](#godot). Steps 1, 3, 4, 6
and 7 are the same for every engine.

> **What this does and does not protect against**
>
> **Does:** gives your servers evidence about the game process that is hard to
> fake quietly: a user-mode collector inventories loaded modules, maps
> executable memory and flags regions no loader-visible module explains, notes
> external overlays and known cheat-driver devices, and writes a hash-chained
> log. The receiver checks the chain and that the collector is the exact
> signed release you registered, started for the session your backend
> reserved. A missing, late, broken or unattested session is itself a signal.
>
> **Does not:** block, kill or ban anything; decide anything on the player's
> PC; stop a cheat that runs below the collector (kernel cheats, DMA hardware,
> a hypervisor), a patched game that never starts the collector, or a genuine
> collector pointed at a different, clean process. In this
> in-game sidecar mode the collector starts after your game has initialized.
> Everything on the player's PC, including these engine plugins, can be
> modified. Treat telemetry as evidence for server-side review, not proof.
> See the [adversarial analysis](adversarial-analysis.md).

## 0. What you need (2 minutes)

- A Windows 10 or 11 x64 PC with Python 3.9 or later on `PATH` (`python
  --version`), and [cosign](https://docs.sigstore.dev/cosign/system_config/installation/)
  to check the download.
- A release that includes the engine packages (`anticheat-unreal-plugin.zip`,
  `anticheat-unity-package.tgz`, `anticheat-godot-addon.zip`). Releases from
  v0.6.0 attach them; `vX.Y.Z` below stands for that release tag.
- This repository at the same tag, for the reference receiver and the example
  backend:

  ```powershell
  git clone --depth 1 --branch vX.Y.Z https://github.com/amandykovxd/anticheat.git
  cd anticheat
  ```

- Your game, as an **x64 Windows build** that you can package or export. The
  engine examples do nothing in the editor, because there the watched process
  would be the editor.

## 1. Download and verify the package (2 minutes)

Every release asset has a Sigstore bundle signed by the release workflow. In
PowerShell, from the repository folder:

```powershell
$v = "vX.Y.Z"
$asset = "anticheat-unreal-plugin.zip"   # or anticheat-unity-package.tgz, anticheat-godot-addon.zip
curl.exe -LO "https://github.com/amandykovxd/anticheat/releases/download/$v/$asset"
curl.exe -LO "https://github.com/amandykovxd/anticheat/releases/download/$v/$asset.sigstore.json"
cosign verify-blob --bundle "$asset.sigstore.json" --certificate-identity "https://github.com/amandykovxd/anticheat/.github/workflows/release.yml@refs/tags/$v" --certificate-oidc-issuer https://token.actions.githubusercontent.com $asset
```

`Verified OK` means the file is the one the release workflow built from that
tag. Do not continue if it fails. The release's `SHA256SUMS` lists the same
archives and is signed the same way; SECURITY.md describes
[checking SLSA provenance](../SECURITY.md#verifying-releases) too.

Each package contains the same four files from the x64 build of that tag, in
the folder the engine code looks in (called `<bundle>` below):

| Engine | `<bundle>` inside the archive |
| --- | --- |
| Unreal | `AnticheatTelemetry/Source/ThirdParty/AnticheatTelemetry/Win64/` |
| Unity | `package/Collector~/windows-x64/` (`.tgz`) |
| Godot | `addons/anticheat_telemetry/bin/windows/` |

- `anticheat.exe`: the collector;
- `attestation-digest.txt`: its attestation identity, printed in CI by
  `anticheat.exe --version` and `anticheat.exe --print-attestation-digest`
  from that exact file;
- `tools/telemetry_shipper.py` and `tools/transport_common.py`: the shipper
  that delivers the log to your receiver.

## 2. Drop it into your game (3 minutes)

### Unreal

1. Extract `anticheat-unreal-plugin.zip` into `<YourProject>/Plugins/`, so
   that you have `Plugins/AnticheatTelemetry/AnticheatTelemetry.uplugin`.
2. The plugin ships as source, so the project must be a C++ project. A
   Blueprint-only project becomes one when you add any C++ class (*Tools > New
   C++ Class*). Open the project and enable *Anticheat Telemetry (example)* if
   it is not already enabled.
3. Nothing else to copy: `AnticheatTelemetry.Build.cs` adds the bundled
   `anticheat.exe` and shipper scripts as `RuntimeDependencies`, so packaging
   the game stages them, and the subsystem finds them through
   `IPluginManager::Get().FindPlugin("AnticheatTelemetry")->GetBaseDir()`.
   To use a collector elsewhere, set `FAnticheatTelemetryConfig::CollectorPath`.
4. Add the `HTTP` module to your game module's `PrivateDependencyModuleNames`
   and ask your backend for a ticket when the game starts, for example in your
   `UGameInstance` subclass:

```cpp
#include "AnticheatTelemetrySubsystem.h"
#include "HttpModule.h"
#include "Interfaces/IHttpRequest.h"
#include "Interfaces/IHttpResponse.h"

void UMyGameInstance::Init()
{
    Super::Init();
    // Development only: the toy ticket endpoint from step 4. A real game
    // calls its own authenticated backend over HTTPS.
    TSharedRef<IHttpRequest, ESPMode::ThreadSafe> Request = FHttpModule::Get().CreateRequest();
    Request->SetURL(TEXT("http://127.0.0.1:8080/anticheat/ticket"));
    Request->SetVerb(TEXT("POST"));
    Request->SetHeader(TEXT("Content-Type"), TEXT("application/json"));
    Request->SetContentAsString(TEXT("{\"player_id\":\"dev-player\"}"));
    Request->OnProcessRequestComplete().BindWeakLambda(this,
        [this](FHttpRequestPtr, FHttpResponsePtr Response, bool bConnected)
        {
            FAnticheatLaunchTicket Ticket;
            if (!bConnected || !Response.IsValid() ||
                !FAnticheatLaunchTicket::FromJson(Response->GetContentAsString(), Ticket))
            {
                UE_LOG(LogTemp, Error, TEXT("no anticheat ticket"));
                return;
            }
            GetSubsystem<UAnticheatTelemetrySubsystem>()->StartSession(Ticket, FAnticheatTelemetryConfig());
        });
    Request->ProcessRequest();
}
```

Package a **Development** build for Windows (Shipping builds compile logging
out, and you will want the log line in step 6).

### Unity

1. *Window > Package Manager > + > Add package from tarball…* and pick
   `anticheat-unity-package.tgz`. (Or extract `anticheat-unity-package.zip`
   into `<YourProject>/Packages/`.)
2. Nothing else to copy: after a *Windows, x86_64* player build, the package's
   editor script `CopyCollectorIntoPlayer` copies `Collector~/windows-x64/`
   to `<Game>_Data/StreamingAssets/AnticheatTelemetry/`, where
   `AnticheatTelemetryClient` looks by default
   (`Application.streamingAssetsPath`). Unity does not import folders ending
   in `~`, and a package cannot ship `StreamingAssets` itself, hence the build
   step. To use a collector elsewhere, set `collectorPath` to an absolute path.
3. Unity 2022.1 and later refuse plain `http://` requests by default: for this
   walkthrough set *Project Settings > Player > Other Settings > Allow
   downloads over HTTP* to *Allowed in development builds* and tick
   *Development Build*.
4. Ask your backend for a ticket when the game starts:

```csharp
using System.Collections;
using System.Text;
using AnticheatTelemetry;
using UnityEngine;
using UnityEngine.Networking;

public class AnticheatBootstrap : MonoBehaviour
{
    // Development only: the toy ticket endpoint from step 4. A real game
    // calls its own authenticated backend over HTTPS.
    private IEnumerator Start()
    {
        using (var request = new UnityWebRequest("http://127.0.0.1:8080/anticheat/ticket", "POST"))
        {
            request.uploadHandler = new UploadHandlerRaw(Encoding.UTF8.GetBytes("{\"player_id\":\"dev-player\"}"));
            request.downloadHandler = new DownloadHandlerBuffer();
            request.SetRequestHeader("Content-Type", "application/json");
            yield return request.SendWebRequest();
            if (request.result != UnityWebRequest.Result.Success)
            {
                Debug.LogError("no anticheat ticket: " + request.error);
                yield break;
            }
            AnticheatTelemetryClient.Instance.StartSession(LaunchTicket.FromJson(request.downloadHandler.text));
        }
    }
}
```

Unity can also install the package by git URL
(`https://github.com/amandykovxd/anticheat.git?path=/integrations/unity#vX.Y.Z`),
but the repository does not contain `anticheat.exe`, so that install has no
collector: put the verified `anticheat.exe` in
`Assets/StreamingAssets/AnticheatTelemetry/` yourself. The tarball is simpler.

### Godot

1. Extract `anticheat-godot-addon.zip` into your project folder, so that you
   have `res://addons/anticheat_telemetry/plugin.cfg`, and enable *Anticheat
   Telemetry (example)* in *Project > Project Settings > Plugins*. That
   registers the `AnticheatTelemetry` autoload and an export plugin.
2. Nothing else to copy: when you export for Windows (x86_64), the export
   plugin copies `addons/anticheat_telemetry/bin/windows/` next to the
   exported executable, at the same relative path, which is where
   `anticheat_telemetry.gd` resolves `res://addons/anticheat_telemetry/bin/windows/anticheat.exe`
   in an exported build (`ProjectSettings.globalize_path` in the editor, the
   executable's folder once exported). **Do not** add `*.exe` to *Filters to
   export non-resource files*: that would put the collector inside the `.pck`,
   where it cannot be executed. `bin/.gdignore` keeps it out of the `.pck`.
   To use a collector elsewhere, set `AnticheatTelemetry.collector_path`.
3. Ask your backend for a ticket when the game starts:

```gdscript
extends Node

# Development only: the toy ticket endpoint from step 4. A real game calls
# its own authenticated backend over HTTPS.
func _ready() -> void:
    var http := HTTPRequest.new()
    add_child(http)
    http.request_completed.connect(_on_ticket)
    http.request("http://127.0.0.1:8080/anticheat/ticket",
        ["Content-Type: application/json"], HTTPClient.METHOD_POST,
        JSON.stringify({"player_id": "dev-player"}))


func _on_ticket(result: int, code: int, _headers: PackedStringArray, body: PackedByteArray) -> void:
    if result != HTTPRequest.RESULT_SUCCESS or code != 200:
        push_error("no anticheat ticket: %d/%d" % [result, code])
        return
    AnticheatTelemetry.start_session(JSON.parse_string(body.get_string_from_utf8()))
```

Export a debug build for *Windows Desktop*, x86_64.

## 3. Run the reference receiver (2 minutes)

The receiver issues attestation challenges only to collector releases you
registered, by their attestation identity. Read it from the
`attestation-digest.txt` you just verified:

```powershell
$bundle = "<path to the extracted <bundle> folder>"
$id = Get-Content "$bundle\attestation-digest.txt" | ConvertFrom-StringData
(Get-FileHash -Algorithm SHA256 "$bundle\anticheat.exe").Hash.ToLower()   # must equal $id.collector_file_sha256
$trusted = "mygame-win64:$($id.collector_file_sha256):$($id.collector_expected_mapped_sha256):$($id.collector_version)"
```

The value is `<collector-id>:<file-sha256>:<mapped-sha256>:<version>`.
`mygame-win64` is a name you choose; the backend asks for it and the shipper
reports it. Where the digests come from:

- `collector_file_sha256` is the SHA-256 of `anticheat.exe`. You can also find
  it in the `SHA256SUMS` file inside `anticheat-x64.zip` (line
  `bin/anticheat.exe`). The release's top-level `SHA256SUMS` lists the
  archives, not the exe.
- `collector_expected_mapped_sha256` is a digest of the exe's code as Windows
  maps it, with relocations normalized. Only the collector computes it: it is
  in `attestation-digest.txt`, or run `anticheat.exe --print-attestation-digest`
  on any Windows PC.
- `collector_version` comes from `anticheat.exe --version`. If you leave it
  out, the receiver assumes `0.4.0` and rejects newer collectors.

Then generate the two credentials and start the receiver. Keep this window
open, and open the other windows from it (`start powershell`) so that they
inherit the variables:

```powershell
$env:AC_RECEIVER_TOKEN = python -c "import secrets; print(secrets.token_hex(32))"
$env:AC_RECEIVER_OPERATOR_TOKEN = python -c "import secrets; print(secrets.token_hex(32))"
python tools\reference_receiver.py --allow-insecure-http --listen 127.0.0.1 --port 8443 --database "$env:TEMP\ac-receiver.sqlite3" --trusted-collector $trusted
```

It prints `receiver listening on http://127.0.0.1:8443`.

## 4. Run the example backend (1 minute)

In a second window:

```powershell
python integrations\backend\game_backend.py --receiver http://127.0.0.1:8443 --allow-insecure-http serve --collector-id mygame-win64 --port 8080
```

It serves the toy `POST /anticheat/ticket` endpoint your game calls. For each
request it reserves a session with the receiver
(`POST /v1/attestations/challenges`, endpoint token) and prints
`issued session <session_id> …`. A real backend authenticates the player
first; see [`integrations/backend`](../integrations/backend/).

## 5. Start the game (1 minute)

Delete the log and spool of an earlier try, then start your packaged or
exported game. It requests a ticket and starts `anticheat.exe --pid <game> …
--require-attestation` with it. The plugin logs one line with the session and
the local log path:

```text
[Anticheat] collector started for session 3f…a1, log C:\…\anticheat\events.jsonl
```

Where to find it: Unreal writes it to the game's log (`<Project>\Saved\Logs\`
of the Development build), Unity to `Player.log`
(`%USERPROFILE%\AppData\LocalLow\<Company>\<Product>\`), Godot to the console
and `user://logs/godot.log`. The collector's log is under the engine's
writable folder: Unreal `<Saved>\Anticheat\events.jsonl`, Unity
`<persistentDataPath>\anticheat\events.jsonl`, Godot
`<user data dir>\anticheat\events.jsonl`.

## 6. Ship the log (1 minute)

The engine examples can start the shipper themselves (`bStartShipper`,
`startShipper`, `start_shipper`), but they do not pass
`--allow-insecure-http`, so for this local walkthrough run it by hand in a
third window, with the log path from step 5:

```powershell
python "$bundle\tools\telemetry_shipper.py" --log "C:\…\anticheat\events.jsonl" --spool "$env:TEMP\ac-spool.sqlite3" --endpoint http://127.0.0.1:8443 --collector-id mygame-win64 --allow-insecure-http
```

It reads `AC_RECEIVER_TOKEN` from the environment, registers the session the
backend reserved (taken from the attested log record), delivers batches and
sends heartbeats.

## 7. See `verified` (1 minute)

```powershell
python integrations\backend\game_backend.py --receiver http://127.0.0.1:8443 --allow-insecure-http verdict --session-id <session_id>
```

```json
{"verdict": "verified"}
```

`verified` means the receiver has an active session whose attestation matched
your registered release and the nonce it issued. The other answers, and what
to check:

| Verdict | Meaning | Check |
| --- | --- | --- |
| `missing` | the reserved session was never registered | the shipper is running, the game got the ticket, the nonce has not expired (`--attestation-ttl-ms`, five minutes by default) |
| `awaiting_attestation` | telemetry arrived, attestation not anchored yet | wait for the next batch; check the shipper's output |
| `heartbeat_timeout`, `target_exit`, … | the session ended | normal after you close the game |

`status --session-id <session_id>` prints the receiver's full session state
(`GET /v1/sessions/{session_id}`), and `decisions` the audit-only correlation
decisions (`GET /v1/sessions/{session_id}/decisions`, operator token).

If the collector exits at once, the engine reports its exit code: `5` with
`--require-attestation` usually means the receiver does not trust this exact
binary (re-check step 3), `2` a malformed ticket.

## Going to production

- [ ] **TLS everywhere.** Start the receiver with `--cert` and `--key`, drop
      every `--allow-insecure-http`, and give the shipper `--ca-file` if your
      CA is private. Put the receiver behind rate limits.
- [ ] **Two different tokens, 32+ characters, never in the build.** The
      endpoint token (`AC_RECEIVER_TOKEN`) ends up on every player's PC with the
      shipper, so assume players can read it: it cannot read decisions or
      change rules. The operator token (`AC_RECEIVER_OPERATOR_TOKEN`) stays on
      your servers.
- [ ] **A real ticket endpoint.** Replace `serve` with your backend:
      authenticate the player, bind `session_id` to the player and match,
      rate-limit tickets, and call the receiver over HTTPS.
- [ ] **Decide on the server only.** Read `GET /v1/sessions/{session_id}`
      from your backend and apply your policy, for example keep a match
      unranked until `verified` and queue `missing` for review. Never trust
      the plugin's status in the client.
- [ ] **Launcher model if you can.** A launcher (or the
      [watchdog service](watchdog-integration.md)) that starts the game
      suspended, starts the collector first, and runs the shipper sees the
      game from its first instruction and keeps delivering after the game
      exits. See [the integration model](../integrations/README.md).
- [ ] **Python for the shipper.** Players need Python 3.9+ for
      `telemetry_shipper.py`. Ship an embedded Python with your launcher, or
      implement the [transport protocol](transport-integration.md) in it.
- [ ] **User-mode only.** Keep the kernel mode `Off` (the default). The
      optional `AcTelemetry` driver is not Authenticode signed and needs an EV
      certificate and Microsoft attestation signing to load on players' PCs,
      which is out of scope for most indie teams. `--kernel` and
      `--require-kernel` are for teams that sign their own driver.
- [ ] **One registration per release.** Each `--trusted-collector` ID maps to
      exactly one build. When you update the collector, register the new one
      under a new ID (for example `mygame-win64-0.6.0`) and switch your backend
      to it once your players have the update.
- [ ] **Verify what you ship.** Check the cosign signature in your build
      pipeline and pin the release you bundle.
- [ ] **Tell your players.** The collector records executable paths, module
      lists and process IDs; see the data inventory in
      [SECURITY.md](../SECURITY.md#data-inventory) and cover it in your
      privacy policy.

## Not verified

The Unreal, Unity and Godot code and the snippets on this page are written
against each engine's documented API but are not compiled or run in CI, and
the maintainers have not run this walkthrough in the engines. CI does check
that every collector, shipper, receiver and backend flag and every receiver
route on this page exists (`tests/test_integrations.py`), builds the three
packages from every Windows x64 build, and checks that each package puts the
collector where its engine code looks for it.
