# SPDX-License-Identifier: MIT
# Anticheat Telemetry Godot example. EXAMPLE, NOT A PRODUCTION SDK.
#
# Enabling the plugin registers the AnticheatTelemetry autoload.
@tool
extends EditorPlugin

const AUTOLOAD_NAME := "AnticheatTelemetry"
const AUTOLOAD_PATH := "res://addons/anticheat_telemetry/anticheat_telemetry.gd"


func _enable_plugin() -> void:
	add_autoload_singleton(AUTOLOAD_NAME, AUTOLOAD_PATH)


func _disable_plugin() -> void:
	remove_autoload_singleton(AUTOLOAD_NAME)
