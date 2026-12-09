# Integrate with your game

> **These are examples, not a production SDK.** They are small on purpose, so
> that you can read all of them and adapt them. They are MIT licensed like the
> rest of the repository.

| Folder | What it is |
| --- | --- |
| [`backend/`](backend/) | Python (stdlib only): your game server reserves a telemetry session and later reads its state. Tested in CI against the real receiver. |
| [`unity/`](unity/) | UPM package: a `MonoBehaviour` that starts the collector for the running Windows player. |
| [`godot/`](godot/) | Godot 4 addon: an autoload doing the same with `OS.create_process`. |
| [`unreal/`](unreal/) | UE 5 runtime plugin: a `UGameInstanceSubsystem` doing the same with `FPlatformProcess::CreateProc`. |

## The model in one page

Anticheat Telemetry **observes and reports**; it does not block, kill or ban.
Four pieces run in three places:

| Where | What | Trusted? |
| --- | --- | --- |
| Player's PC | your game; `anticheat.exe` (collector) watching the game's PID; optionally the `AcTelemetry` driver; `telemetry_shipper.py` delivering the log | **No.** The player owns this machine. |
| Your servers | your game backend; `reference_receiver.py` (or your own receiver implementing the same protocol) | Yes |
| Your operators | the operator token, correlation rules, decisions | Yes |

Everything on the player's PC can be stopped, modified or faked, including the
engine plugins in this folder. That is why:

- the **session** is reserved by your backend, not invented by the client;
- the **collector** proves which release it is with a one-time server nonce
  (`--attestation-challenge`, `--attestation-nonce`, `--attestation-session`),
  inside a hash chain that the receiver recomputes;
- **decisions happen on the server**, from what the receiver accepted: an
  attested, continuous, heartbeating session, or the absence of one. The
  client-side status events in these examples are for UX and diagnostics only.

### Two ways to start the collector

**Launcher (recommended).** Your launcher (or the
[watchdog service](../docs/watchdog-integration.md)) creates the game
suspended, starts the collector with `--pid`, waits for
`kernel_driver_connected` when the driver is required, then resumes the game,
and supervises the shipper. This captures image loads from the first
instruction and survives the game crashing. See
[Integration](../docs/wiki/Integration.md).

**In-game sidecar (these engine examples).** The game starts the collector for
its own PID after it has the ticket. Easier to adopt, no launcher needed, but
the collector starts after the game has initialized (modules loaded earlier
are still inventoried at the first scan, but their load events are not seen),
and a tampered game can simply not start it. Your server must therefore treat
"no verified session" as a signal in itself.

### Sequence

```mermaid
sequenceDiagram
    autonumber
    participant G as Game client (untrusted)
    participant B as Your game backend
    participant R as Receiver
    participant C as anticheat.exe
    participant S as telemetry_shipper.py

    G->>B: join match (player already authenticated)
    B->>R: POST /v1/attestations/challenges {collector_id} [endpoint token]
    R-->>B: challenge_id, nonce, session_id (reserved, expires)
    B->>B: bind session_id to player + match
    B-->>G: launch ticket {collector_id, challenge_id, nonce, session_id}
    G->>C: start --pid GAME_PID --log LOG --attestation-challenge/-nonce/-session --require-attestation
    G->>S: (optional) start --log LOG --endpoint RECEIVER --collector-id ID
    C->>C: scan game process, write hash-chained JSONL incl. collector_attestation_observed
    S->>R: POST /v1/sessions {requested_session_id = session_id}
    S->>R: POST /v1/sessions/{id}/batches, /heartbeat
    R->>R: recompute chain, verify attestation, track heartbeat deadline
    B->>R: GET /v1/sessions/{session_id} [endpoint token]
    B->>R: GET /v1/sessions/{session_id}/decisions [operator token]
    B->>B: apply your policy (server-side only)
```

### Before you start

1. Download the signed engine package for your engine
   (`anticheat-unreal-plugin.zip`, `anticheat-unity-package.tgz` or
   `anticheat-godot-addon.zip`, releases after v0.5.0): each carries the x64
   `anticheat.exe` where the example looks for it and stages it with your
   build. The [indie quickstart](../docs/indie-quickstart.md) walks through
   it end to end.
2. Register the release with the receiver, using the identity in the
   package's `attestation-digest.txt` (or run
   `anticheat.exe --print-attestation-digest` on a clean Windows host):
   `--trusted-collector <collector-id>:<file-sha256>:<mapped-sha256>:<version>:<build-sha256>`.
   The receiver issues challenges only to registered collector IDs.
3. Give the receiver an endpoint token and an operator token (different, 32+
   characters each) through its environment, and TLS.
4. Decide who runs the shipper. The engine examples can start it, but the
   launcher or watchdog service is more robust: it keeps delivering after the
   game exits.

### What each example does not do

- No P/Invoke, IOCTL or other direct access to the kernel driver. The collector
  owns that interface ([driver integration](../docs/driver-integration.md)).
- No enforcement, kicking or banning in the client.
- No token handling beyond inheriting `AC_RECEIVER_TOKEN` from the environment
  for the optional shipper.

### Checked so docs cannot drift

[`tests/test_integrations.py`](../tests/test_integrations.py) runs in CI and
fails when an example uses a collector flag that `src/main.c` does not parse,
a shipper or receiver flag that the tools do not accept, or a receiver route
or credential that `tools/reference_receiver.py` does not serve that way. It
also runs `backend/game_backend.py` against a real receiver. The Unity, Godot
and Unreal code is not compiled in CI (no engines on the runners); see each
README's "Not verified" section.
