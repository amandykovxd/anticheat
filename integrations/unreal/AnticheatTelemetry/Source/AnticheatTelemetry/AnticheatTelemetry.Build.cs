// SPDX-License-Identifier: MIT
// Anticheat Telemetry Unreal example. EXAMPLE, NOT A PRODUCTION SDK.

using System;
using System.IO;
using UnrealBuildTool;

public class AnticheatTelemetry : ModuleRules
{
	// The release asset anticheat-unreal-plugin.zip puts the signed x64
	// collector here, relative to the plugin folder. The subsystem looks for
	// it at the same place (see BundledDirectory in the .cpp). It is under
	// Source/ rather than Binaries/ so that cleaning Binaries/ or the usual
	// Unreal .gitignore (Plugins/*/Binaries/*) does not drop it.
	private const string BundledDirectory = "Source/ThirdParty/AnticheatTelemetry/Win64";

	public AnticheatTelemetry(ReadOnlyTargetRules Target) : base(Target)
	{
		PCHUsage = PCHUsageMode.UseExplicitOrSharedPCHs;

		PublicDependencyModuleNames.AddRange(new string[] { "Core", "CoreUObject", "Engine" });
		// Json: parse the event name of each local log record for display.
		// Projects: IPluginManager, to find the bundled collector at run time.
		PrivateDependencyModuleNames.AddRange(new string[] { "Json", "Projects" });

		if (Target.Platform != UnrealTargetPlatform.Win64)
		{
			return;
		}
		// Stage the bundled collector (and the optional shipper scripts) with
		// the packaged game as loose files: an .exe cannot run from a .pak.
		string[] Bundled =
		{
			"anticheat.exe",
			"tools/telemetry_shipper.py",
			"tools/transport_common.py",
		};
		foreach (string Entry in Bundled)
		{
			string Relative = BundledDirectory + "/" + Entry;
			if (File.Exists(Path.Combine(PluginDirectory, Relative)))
			{
				RuntimeDependencies.Add("$(PluginDir)/" + Relative, StagedFileType.NonUFS);
			}
			else if (Entry == "anticheat.exe")
			{
				// A source checkout has no collector. Either install the
				// release plugin zip, or set CollectorPath and stage the exe
				// yourself.
				Console.WriteLine(
					"AnticheatTelemetry: warning: {0} not found; the packaged game will not include the collector",
					Path.Combine(PluginDirectory, Relative));
			}
		}
	}
}
