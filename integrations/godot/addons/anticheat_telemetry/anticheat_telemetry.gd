# SPDX-License-Identifier: MIT
# Anticheat Telemetry Godot example. EXAMPLE, NOT A PRODUCTION SDK.
#
# Autoload "AnticheatTelemetry". On an exported Windows build it starts
# anticheat.exe as a sidecar that watches this game process (--pid), optionally
# starts the telemetry shipper, and reports the sidecar's state through signals.
# It never talks to the kernel driver and never decides anything: your servers
# decide from the telemetry the shipper delivers to the receiver.
extends Node

enum Status { UNSUPPORTED, IDLE, RUNNING, EXITED, FAILED }
enum KernelMode { OFF, IF_AVAILABLE, REQUIRED }

## Emitted whenever `status` changes.
signal status_changed(new_status: int)
## Emitted once when the collector exits; codes come from src/main.c.
signal collector_exited(exit_code: int, description: String)
## Each new record of the local log. For display only: the game is untrusted.
signal collector_event(event_name: String, severity: String, raw_line: String)

# Where anticheat-godot-addon.zip puts the collector. export_plugin.gd copies
# this folder next to the exported game executable, at the same relative path.
const BUNDLED_DIR := "res://addons/anticheat_telemetry/bin/windows"

# Configuration: set these before start_session(). res:// paths resolve to the
# project folder in the editor and to the folder that holds the game executable
# in an exported build (see _resolve); other relative paths resolve against the
# folder that holds the game executable.
var collector_path := BUNDLED_DIR + "/anticheat.exe"
var kernel_mode: KernelMode = KernelMode.OFF
var interval_ms := 5000  # 1000..3600000
# Optional shipper. Off by default: delivering from your launcher or the
# watchdog service is more robust. The shipper reads AC_RECEIVER_TOKEN from
# the environment this game inherited; never put the token in the build.
var start_shipper := false
var shipper_command := PackedStringArray(["python.exe", BUNDLED_DIR + "/tools/telemetry_shipper.py"])
var receiver_url := "https://telemetry.example.com:8443"
var receiver_ca_file := ""

var status: int = Status.IDLE
var session_id := ""
var log_path := ""

var _collector_pid := -1
var _shipper_pid := -1
var _log_offset := 0
var _pending := ""
var _timer: Timer
var _hex32 := RegEx.create_from_string("^[0-9a-f]{32}$")
var _hex64 := RegEx.create_from_string("^[0-9a-f]{64}$")


func _ready() -> void:
	if not is_supported():
		_set_status(Status.UNSUPPORTED)


## Exported Windows builds only. In the editor the watched process would be the
## editor itself, so the example does nothing there.
static func is_supported() -> bool:
	return OS.get_name() == "Windows" and not OS.has_feature("editor")


static func describe_exit_code(code: int) -> String:
	match code:
		0: return "ok (target exited or collector stopped)"
		2: return "usage error (bad flags or malformed ticket)"
		3: return "cannot open the log file"
		4: return "target process not found"
		5: return "access denied (target, driver, manifest or attestation requirement)"
		6: return "internal error"
		-1: return "exit code unavailable"
	return "unknown exit code %d" % code


## Start watching this process with the launch ticket from your backend:
## {"collector_id", "challenge_id", "nonce", "session_id", "expires_at_ms"}.
## Call it as soon as you have the ticket; the nonce is single-use and expires.
func start_session(ticket: Dictionary) -> bool:
	if not is_supported():
		_set_status(Status.UNSUPPORTED)
		return false
	if _collector_pid != -1:
		push_warning("[Anticheat] a session is already running")
		return false
	if not _is_well_formed(ticket):
		push_error("[Anticheat] malformed launch ticket")
		_set_status(Status.FAILED)
		return false

	var directory := OS.get_user_data_dir().path_join("anticheat")
	DirAccess.make_dir_recursive_absolute(directory)  # the collector does not create folders
	log_path = directory.path_join("events.jsonl")
	session_id = ticket["session_id"]
	_log_offset = 0
	if FileAccess.file_exists(log_path):
		var existing := FileAccess.open(log_path, FileAccess.READ)
		if existing != null:
			_log_offset = existing.get_length()

	var arguments := PackedStringArray([
		"--pid", str(OS.get_process_id()),
		"--log", log_path,
		"--quiet",  # nobody reads the sidecar's stdout
		"--interval-ms", str(interval_ms),
		"--attestation-challenge", ticket["challenge_id"],
		"--attestation-nonce", ticket["nonce"],
		"--attestation-session", ticket["session_id"],
		"--require-attestation",
	])
	if kernel_mode != KernelMode.OFF:
		arguments.append("--kernel")
	if kernel_mode == KernelMode.REQUIRED:
		arguments.append("--require-kernel")

	var collector := _resolve(collector_path)
	if not FileAccess.file_exists(collector):
		push_error("[Anticheat] collector not found at %s: install the release addon zip and export with the plugin enabled, or set collector_path" % collector)
		_set_status(Status.FAILED)
		return false
	# create_process quotes arguments that contain spaces on Windows.
	_collector_pid = OS.create_process(collector, arguments)
	if _collector_pid == -1:
		push_error("[Anticheat] cannot start " + collector)
		_set_status(Status.FAILED)
		return false
	_set_status(Status.RUNNING)
	print("[Anticheat] collector started for session %s, log %s" % [session_id, log_path])

	if start_shipper and shipper_command.size() > 0:
		var shipper_arguments := shipper_command.slice(1)
		# A relative script path is resolved like the collector path.
		for index in shipper_arguments.size():
			if shipper_arguments[index].ends_with(".py"):
				shipper_arguments[index] = _resolve(shipper_arguments[index])
		shipper_arguments.append_array(PackedStringArray([
			"--log", log_path,
			"--spool", directory.path_join("transport.sqlite3"),
			"--endpoint", receiver_url,
			"--collector-id", ticket["collector_id"],
		]))
		if receiver_ca_file != "":
			shipper_arguments.append_array(PackedStringArray(["--ca-file", _resolve(receiver_ca_file)]))
		_shipper_pid = OS.create_process(shipper_command[0], shipper_arguments)

	_timer = Timer.new()
	_timer.wait_time = 0.5
	_timer.timeout.connect(_poll)
	add_child(_timer)
	_timer.start()
	return true


## Stop the optional shipper. The collector stops by itself when this process
## exits (it logs target_exited and exits 0). Unsent batches stay in the spool.
func stop_shipper() -> void:
	if _shipper_pid != -1 and OS.is_process_running(_shipper_pid):
		OS.kill(_shipper_pid)
	_shipper_pid = -1


func _exit_tree() -> void:
	stop_shipper()


func _poll() -> void:
	_read_new_log_lines()
	if _collector_pid == -1 or OS.is_process_running(_collector_pid):
		return
	var code := -1
	# OS.get_process_exit_code() is not available in every Godot 4 release.
	if OS.has_method("get_process_exit_code"):
		code = OS.call("get_process_exit_code", _collector_pid)
	_collector_pid = -1
	_timer.stop()
	# A collector that dies mid-game is not a verdict: the receiver sees the
	# session go quiet and your server policy decides.
	_set_status(Status.EXITED if code == 0 else Status.FAILED)
	collector_exited.emit(code, describe_exit_code(code))


func _read_new_log_lines() -> void:
	if log_path == "" or not FileAccess.file_exists(log_path):
		return
	var file := FileAccess.open(log_path, FileAccess.READ)
	if file == null:
		return
	var length := file.get_length()
	if length < _log_offset:
		_log_offset = 0  # the collector rotated the log: new segment
		_pending = ""
	if length == _log_offset:
		return
	file.seek(_log_offset)
	_pending += file.get_buffer(length - _log_offset).get_string_from_utf8()
	_log_offset = length

	var end := _pending.rfind("\n")
	if end < 0:
		return
	var complete := _pending.substr(0, end)
	_pending = _pending.substr(end + 1)
	for line in complete.split("\n", false):
		var record = JSON.parse_string(line)
		if record is Dictionary:
			collector_event.emit(str(record.get("event", "")), str(record.get("severity", "")), line)


func _is_well_formed(ticket: Dictionary) -> bool:
	return (
		str(ticket.get("collector_id", "")) != ""
		and _hex32.search(str(ticket.get("challenge_id", ""))) != null
		and _hex64.search(str(ticket.get("nonce", ""))) != null
		and _hex32.search(str(ticket.get("session_id", ""))) != null
	)


func _resolve(path: String) -> String:
	# res:// is inside the .pck in an exported build, where nothing can be
	# executed, so it maps to the executable's folder instead (the pattern the
	# ProjectSettings.globalize_path documentation recommends).
	if path.begins_with("res://"):
		if OS.has_feature("editor"):
			return ProjectSettings.globalize_path(path)
		return OS.get_executable_path().get_base_dir().path_join(path.trim_prefix("res://"))
	if path.begins_with("user://"):
		return ProjectSettings.globalize_path(path)
	if path.is_absolute_path():
		return path
	return OS.get_executable_path().get_base_dir().path_join(path)


func _set_status(new_status: int) -> void:
	if status == new_status:
		return
	status = new_status
	status_changed.emit(new_status)
