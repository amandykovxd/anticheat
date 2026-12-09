# Godot 4 example: collector sidecar

> **Example, not a production SDK.** Read [the integration model](../README.md)
> first: this addon runs inside the game process, which a cheater controls.

The `AnticheatTelemetry` autoload, on an exported Windows build:

1. takes the launch ticket that **your game backend** obtained from the receiver
   (see [`../backend`](../backend/));
2. starts `anticheat.exe` with `OS.create_process`: `--pid <OS.get_process_id()>
   --log <OS.get_user_data_dir()>/anticheat/events.jsonl --quiet --interval-ms 5000
   --attestation-challenge … --attestation-nonce … --attestation-session …
   --require-attestation` (plus `--kernel` / `--require-kernel` if you set
   `kernel_mode`);
3. optionally starts `telemetry_shipper.py` for the same log;
4. polls the sidecar with `OS.is_process_running` twice a second and emits
   `status_changed`, `collector_exited(code, description)` and, for display
   only, `collector_event(name, severity, raw_line)`.

In the editor and on other platforms `start_session` returns `false` and the
status is `UNSUPPORTED`.

## Install

Copy `addons/anticheat_telemetry` into your project, then enable *Anticheat
Telemetry (example)* in *Project > Project Settings > Plugins*. Ship the signed
release `anticheat.exe` next to your exported game, by default in
`Anticheat/anticheat.exe` beside the game executable.

## Use

```gdscript
func _on_ticket_received(body: String) -> void:
	# body comes from your own backend, after the player has logged in.
	var ticket: Dictionary = JSON.parse_string(body)
	AnticheatTelemetry.status_changed.connect(func(s): print("anticheat status ", s))
	AnticheatTelemetry.collector_exited.connect(func(code, why): push_warning("anticheat exited %d: %s" % [code, why]))
	AnticheatTelemetry.start_session(ticket)
```

Start the session as soon as you have the ticket: the nonce is single-use and
expires after the receiver's `--attestation-ttl-ms` (five minutes by default).

The exit code is reported where the engine exposes
`OS.get_process_exit_code()` (recent Godot 4 releases); elsewhere it is `-1`.

## What the client must not do

- Do not decide anything from the signals. A modified client can fake them.
  Your server reads the receiver (`GET /v1/sessions/{session_id}`) and applies
  your policy.
- Do not put tokens in the export. The optional shipper reads
  `AC_RECEIVER_TOKEN` from the environment the game inherits from its launcher.

## Not verified

This script was written against the Godot 4 API but has not been run in Godot
by the maintainers. `tests/test_integrations.py` checks that every collector
and shipper flag used here exists in the real CLI.
