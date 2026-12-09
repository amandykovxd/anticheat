# SPDX-License-Identifier: MIT
# Anticheat Telemetry Godot example. EXAMPLE, NOT A PRODUCTION SDK.
#
# Copies addons/anticheat_telemetry/bin/windows (the collector and the
# optional shipper scripts from anticheat-godot-addon.zip) next to an exported
# Windows executable, at the same relative path, which is where
# anticheat_telemetry.gd looks for it in an exported build.
#
# An export filter ("Filters to export non-resource files") is NOT the way to
# ship the collector: it would put anticheat.exe inside the .pck, and a file
# inside the .pck cannot be executed. bin/.gdignore keeps the folder out of
# the resource system and the .pck altogether.
@tool
extends EditorExportPlugin

const BUNDLED_DIR := "addons/anticheat_telemetry/bin/windows"

var _target_dir := ""


func _get_name() -> String:
	return "AnticheatTelemetryCollector"


func _export_begin(features: PackedStringArray, _is_debug: bool, path: String, _flags: int) -> void:
	_target_dir = ""
	if not features.has("windows"):
		return
	if features.has("x86_32"):
		push_warning("[Anticheat] the bundled collector is x64; it is not copied into a 32-bit export")
		return
	var export_path := path
	if export_path.is_relative_path():
		export_path = ProjectSettings.globalize_path("res://").path_join(export_path)
	_target_dir = export_path.get_base_dir().path_join(BUNDLED_DIR)


func _export_end() -> void:
	if _target_dir == "":
		return
	var source := ProjectSettings.globalize_path("res://" + BUNDLED_DIR)
	if not FileAccess.file_exists(source.path_join("anticheat.exe")):
		push_warning("[Anticheat] %s/anticheat.exe not found; the export has no collector. Install the release addon zip." % source)
		return
	var error := _copy_tree(source, _target_dir)
	if error != OK:
		push_error("[Anticheat] copying the collector to %s failed: %s" % [_target_dir, error_string(error)])
	_target_dir = ""


func _copy_tree(source: String, target: String) -> Error:
	var error := DirAccess.make_dir_recursive_absolute(target)
	if error != OK:
		return error
	for file in DirAccess.get_files_at(source):
		error = DirAccess.copy_absolute(source.path_join(file), target.path_join(file))
		if error != OK:
			return error
	for directory in DirAccess.get_directories_at(source):
		error = _copy_tree(source.path_join(directory), target.path_join(directory))
		if error != OK:
			return error
	return OK
