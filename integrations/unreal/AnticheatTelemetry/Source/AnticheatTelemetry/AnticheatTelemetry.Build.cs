// SPDX-License-Identifier: MIT
// Anticheat Telemetry Unreal example. EXAMPLE, NOT A PRODUCTION SDK.

using UnrealBuildTool;

public class AnticheatTelemetry : ModuleRules
{
	public AnticheatTelemetry(ReadOnlyTargetRules Target) : base(Target)
	{
		PCHUsage = PCHUsageMode.UseExplicitOrSharedPCHs;

		PublicDependencyModuleNames.AddRange(new string[] { "Core", "CoreUObject", "Engine" });
		// Json: parse the event name of each local log record for display.
		PrivateDependencyModuleNames.AddRange(new string[] { "Json" });

		// anticheat.exe is not built by this plugin. Stage the signed release
		// binary with your game, e.g. in your game module's Build.cs:
		//   RuntimeDependencies.Add("$(ProjectDir)/Anticheat/anticheat.exe", StagedFileType.NonUFS);
	}
}
