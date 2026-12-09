// SPDX-License-Identifier: MIT
// Anticheat Telemetry Unity example. EXAMPLE, NOT A PRODUCTION SDK.
//
// After a Windows x64 player build, copies the collector bundled in this
// package (Collector~/windows-x64, present in the release package
// anticheat-unity-package.tgz/.zip) into the player's
// <Game>_Data/StreamingAssets/AnticheatTelemetry/, where
// AnticheatTelemetryClient looks for it by default.
//
// Unity does not import folders whose name ends in "~", so the collector is
// never treated as an asset, and a package cannot ship StreamingAssets
// itself; hence this build step. If you put your own copy in
// Assets/StreamingAssets/AnticheatTelemetry/anticheat.exe (for example with a
// git URL install, which has no collector), Unity copies that one and this
// step leaves it alone.

using System.IO;
using UnityEditor;
using UnityEditor.Build;
using UnityEditor.Build.Reporting;
using UnityEngine;

namespace AnticheatTelemetry.EditorSupport
{
    internal sealed class CopyCollectorIntoPlayer : IPostprocessBuildWithReport
    {
        public const string PackageName = "io.github.amandykovxd.anticheat-telemetry";
        public const string BundledFolder = "Collector~/windows-x64";
        public const string StreamingAssetsFolder = "AnticheatTelemetry";

        public int callbackOrder => 0;

        public void OnPostprocessBuild(BuildReport report)
        {
            BuildTarget target = report.summary.platform;
            if (target == BuildTarget.StandaloneWindows)
            {
                Debug.LogWarning("[Anticheat] the bundled collector is x64; it is not copied into a 32-bit Windows player.");
                return;
            }
            if (target != BuildTarget.StandaloneWindows64)
            {
                return;
            }

            // outputPath is <folder>/<Game>.exe for a Windows player.
            string playerExe = report.summary.outputPath;
            string destination = Path.Combine(
                Path.GetDirectoryName(playerExe),
                Path.GetFileNameWithoutExtension(playerExe) + "_Data",
                "StreamingAssets",
                StreamingAssetsFolder);
            if (File.Exists(Path.Combine(destination, "anticheat.exe")))
            {
                Debug.Log("[Anticheat] using the collector from Assets/StreamingAssets/" + StreamingAssetsFolder + ".");
                return;
            }

            var package = UnityEditor.PackageManager.PackageInfo.FindForAssetPath("Packages/" + PackageName);
            string source = package == null ? null : Path.Combine(package.resolvedPath, BundledFolder);
            if (source == null || !File.Exists(Path.Combine(source, "anticheat.exe")))
            {
                Debug.LogWarning(
                    "[Anticheat] no bundled collector in this package (a git URL install has none). " +
                    "The player will report 'collector not found'. Install anticheat-unity-package.tgz from a " +
                    "release, or put anticheat.exe in Assets/StreamingAssets/" + StreamingAssetsFolder + "/.");
                return;
            }
            CopyDirectory(source, destination);
            Debug.Log("[Anticheat] copied the collector to " + destination + ".");
        }

        private static void CopyDirectory(string source, string destination)
        {
            Directory.CreateDirectory(destination);
            foreach (string file in Directory.GetFiles(source))
            {
                File.Copy(file, Path.Combine(destination, Path.GetFileName(file)), true);
            }
            foreach (string directory in Directory.GetDirectories(source))
            {
                CopyDirectory(directory, Path.Combine(destination, Path.GetFileName(directory)));
            }
        }
    }
}
