# SPDX-License-Identifier: MIT
# Anticheat Telemetry Godot example. EXAMPLE, NOT A PRODUCTION SDK.
#
# Enabling the plugin registers the AnticheatTelemetry autoload and an export
# plugin that copies the bundled collector next to exported Windows builds.
@tool
extends EditorPlugin

const AUTOLOAD_NAME := "AnticheatTelemetry"
const AUTOLOAD_PATH := "res://addons/anticheat_telemetry/anticheat_telemetry.gd"
const ExportPlugin := preload("res://addons/anticheat_telemetry/export_plugin.gd")

var _export_plugin: EditorExportPlugin


func _enter_tree() -> void:
	_export_plugin = ExportPlugin.new()
	add_export_plugin(_export_plugin)


func _exit_tree() -> void:
	remove_export_plugin(_export_plugin)
	_export_plugin = null


func _enable_plugin() -> void:
	add_autoload_singleton(AUTOLOAD_NAME, AUTOLOAD_PATH)


func _disable_plugin() -> void:
	remove_autoload_singleton(AUTOLOAD_NAME)
