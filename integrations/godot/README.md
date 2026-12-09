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

**From a release (recommended).** Download `anticheat-godot-addon.zip` (and
its `.sigstore.json`) from a release after v0.5.0, check it with cosign, and
extract it into your project folder (see the
[indie quickstart](../../docs/indie-quickstart.md)). Then enable *Anticheat
Telemetry (example)* in *Project > Project Settings > Plugins*. The zip holds:

```text
addons/anticheat_telemetry/
  plugin.cfg, plugin.gd, anticheat_telemetry.gd, export_plugin.gd
  bin/.gdignore                      keeps bin/ out of the resource system and the .pck
  bin/windows/anticheat.exe          x64 collector
  bin/windows/attestation-digest.txt its identity for --trusted-collector
  bin/windows/tools/telemetry_shipper.py, tools/transport_common.py
```

The default `collector_path` is
`res://addons/anticheat_telemetry/bin/windows/anticheat.exe`. `_resolve` maps
it with `ProjectSettings.globalize_path` in the editor and to
`<folder of the game executable>/addons/anticheat_telemetry/bin/windows/anticheat.exe`
in an exported build, because nothing inside the `.pck` can be executed.

**Shipping the exe with an export.** The plugin registers an
`EditorExportPlugin` (`export_plugin.gd`) that, after a Windows x86_64 export,
copies `bin/windows/` to that folder next to the exported executable. No export
filter is needed, and adding `*.exe` to *Filters to export non-resource files*
would be wrong: it puts the collector inside the `.pck`. If you export without
the plugin enabled, copy `addons/anticheat_telemetry/bin/windows/` next to the
executable yourself.

**From this repository.** Copy `addons/anticheat_telemetry` and put the signed
release `anticheat.exe` in `addons/anticheat_telemetry/bin/windows/` yourself.

**Override.** Set `collector_path` to an absolute path, or a relative one
(resolved against the executable's folder).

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

These scripts were written against the Godot 4 API but have not been run in
Godot by the maintainers; in particular the export plugin's copy step has not
been exercised in a real export. `tests/test_integrations.py` checks that
every collector and shipper flag used here exists in the real CLI, and that
the scripts look for the collector where `tools/package_engine_integrations.py`
puts it; CI builds the addon zip from every Windows x64 build.
