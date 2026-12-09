// SPDX-License-Identifier: MIT
// Anticheat Telemetry Unity example. EXAMPLE, NOT A PRODUCTION SDK.
//
// Starts anticheat.exe as a sidecar that watches this player process
// (--pid <our pid>), optionally starts the telemetry shipper, and reports the
// sidecar's state to the game. It does not talk to the kernel driver and does
// not decide anything: decisions are made by your servers from the telemetry
// the shipper delivers to the receiver.

using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using UnityEngine;

namespace AnticheatTelemetry
{
    public enum KernelMode
    {
        /// <summary>User-mode scanning only. No driver needed.</summary>
        Off,
        /// <summary>--kernel: use the AcTelemetry driver when it is installed.</summary>
        IfAvailable,
        /// <summary>--kernel --require-kernel: the collector fails without the driver.</summary>
        Required,
    }

    [DisallowMultipleComponent]
    public sealed class AnticheatTelemetryClient : MonoBehaviour
    {
        // Relative paths below resolve against Application.streamingAssetsPath
        // (<Game>_Data/StreamingAssets in a Windows player). The release
        // package's build step (Editor/CopyCollectorIntoPlayer.cs) copies the
        // bundled collector to StreamingAssets/AnticheatTelemetry/.
        [Header("Collector (relative paths: StreamingAssets)")]
        [Tooltip("Default: the collector the package copies into the build. Set an absolute path to override.")]
        public string collectorPath = "AnticheatTelemetry/anticheat.exe";
        public KernelMode kernelMode = KernelMode.Off;
        [Range(1000, 3600000)]
        public int intervalMs = 5000;

        [Header("Optional shipper (delivers the log to your receiver)")]
        [Tooltip("Off: deliver from your launcher or the watchdog service instead (recommended).")]
        public bool startShipper = false;
        [Tooltip("Executable then leading arguments. A relative .py path resolves against StreamingAssets. Runs in the player folder.")]
        public string[] shipperCommand = { "python.exe", "AnticheatTelemetry/tools/telemetry_shipper.py" };
        public string receiverUrl = "https://telemetry.example.com:8443";
        [Tooltip("Optional PEM CA bundle for the receiver, relative to StreamingAssets.")]
        public string receiverCaFile = "";

        /// <summary>Raised on the main thread whenever Status changes.</summary>
        public event Action<TelemetryStatus> StatusChanged;
        /// <summary>Raised on the main thread with the collector's exit code.</summary>
        public event Action<int, string> CollectorExited;
        /// <summary>Raised on the main thread for each new local log record (informational).</summary>
        public event Action<CollectorEvent> CollectorEventLogged;

        public TelemetryStatus Status { get; private set; } = TelemetryStatus.Idle;
        public string SessionId { get; private set; }
        public string LogPath { get; private set; }

        private static AnticheatTelemetryClient instance;

        /// <summary>Returns the single client, creating a persistent GameObject on first use.</summary>
        public static AnticheatTelemetryClient Instance
        {
            get
            {
                if (instance == null)
                {
                    var host = new GameObject("AnticheatTelemetry");
                    DontDestroyOnLoad(host);
                    instance = host.AddComponent<AnticheatTelemetryClient>();
                }
                return instance;
            }
        }

        /// <summary>Collector exit codes, from src/main.c.</summary>
        public static string DescribeExitCode(int code)
        {
            switch (code)
            {
                case 0: return "ok (target exited or collector stopped)";
                case 2: return "usage error (bad flags or malformed ticket)";
                case 3: return "cannot open the log file";
                case 4: return "target process not found";
                case 5: return "access denied (target, driver, manifest or attestation requirement)";
                case 6: return "internal error";
                default: return "unknown exit code " + code;
            }
        }

        private void Awake()
        {
            if (instance != null && instance != this)
            {
                Destroy(this);
                return;
            }
            instance = this;
#if !(UNITY_STANDALONE_WIN && !UNITY_EDITOR)
            SetStatus(TelemetryStatus.Unsupported);
#endif
        }

#if UNITY_STANDALONE_WIN && !UNITY_EDITOR
        // Windows standalone player only. In the editor the "game" would be the
        // Unity editor process, so the example deliberately does nothing there.

        private System.Diagnostics.Process collector;
        private System.Diagnostics.Process shipper;
        private long logOffset;
        private float nextPoll;
        private readonly StringBuilder pending = new StringBuilder();

        // The collector writes the envelope keys in a fixed order (seq,
        // timestamp, severity, event, ...) before "details", so the first match
        // of each key is the envelope's. Good enough for a status display.
        private static readonly Regex EventField = new Regex("\"event\":\"([^\"]*)\"");
        private static readonly Regex SeverityField = new Regex("\"severity\":\"([^\"]*)\"");

        private static string PlayerFolder
        {
            // Application.dataPath is <Game>/<Game>_Data in a Windows player.
            get { return Path.GetDirectoryName(Application.dataPath); }
        }

        /// <summary>
        /// Start watching this process with the ticket your backend issued.
        /// Call it once per run, as soon as you have the ticket (the nonce
        /// expires). Returns false when the collector could not be started.
        /// </summary>
        public bool StartSession(LaunchTicket ticket)
        {
            if (collector != null)
            {
                Debug.LogWarning("[Anticheat] a session is already running");
                return false;
            }
            if (ticket == null || !ticket.IsWellFormed())
            {
                Debug.LogError("[Anticheat] malformed launch ticket");
                SetStatus(TelemetryStatus.Failed);
                return false;
            }

            string directory = Path.Combine(Application.persistentDataPath, "anticheat");
            Directory.CreateDirectory(directory); // the collector does not create folders
            LogPath = Path.Combine(directory, "events.jsonl");
            SessionId = ticket.session_id;
            logOffset = File.Exists(LogPath) ? new FileInfo(LogPath).Length : 0;

            var arguments = new List<string>
            {
                "--pid", System.Diagnostics.Process.GetCurrentProcess().Id.ToString(),
                "--log", LogPath,
                "--quiet", // nobody reads the sidecar's stdout
                "--interval-ms", intervalMs.ToString(),
                "--attestation-challenge", ticket.challenge_id,
                "--attestation-nonce", ticket.nonce,
                "--attestation-session", ticket.session_id,
                "--require-attestation",
            };
            if (kernelMode != KernelMode.Off)
            {
                arguments.Add("--kernel");
            }
            if (kernelMode == KernelMode.Required)
            {
                arguments.Add("--require-kernel");
            }

            string collectorFile = Resolve(collectorPath);
            if (!File.Exists(collectorFile))
            {
                Debug.LogError("[Anticheat] collector not found at " + collectorFile +
                    ": install the release package (anticheat-unity-package.tgz) or set collectorPath");
                SetStatus(TelemetryStatus.Failed);
                return false;
            }
            collector = Launch(collectorFile, arguments);
            if (collector == null)
            {
                SetStatus(TelemetryStatus.Failed);
                return false;
            }
            SetStatus(TelemetryStatus.Running);
            Debug.Log("[Anticheat] collector started for session " + SessionId + ", log " + LogPath);

            if (startShipper && shipperCommand != null && shipperCommand.Length > 0)
            {
                // The shipper reads the endpoint token from AC_RECEIVER_TOKEN,
                // which this process inherits from its launcher. Never compile
                // the token into the build.
                var shipperArguments = new List<string>();
                for (int index = 1; index < shipperCommand.Length; index++)
                {
                    string argument = shipperCommand[index];
                    shipperArguments.Add(argument.EndsWith(".py", StringComparison.OrdinalIgnoreCase)
                        ? Resolve(argument)
                        : argument);
                }
                shipperArguments.AddRange(new[]
                {
                    "--log", LogPath,
                    "--spool", Path.Combine(directory, "transport.sqlite3"),
                    "--endpoint", receiverUrl,
                    "--collector-id", ticket.collector_id,
                });
                if (!string.IsNullOrEmpty(receiverCaFile))
                {
                    shipperArguments.Add("--ca-file");
                    shipperArguments.Add(Resolve(receiverCaFile));
                }
                shipper = Launch(shipperCommand[0], shipperArguments);
            }
            return true;
        }

        /// <summary>Stop the optional shipper. The collector stops by itself
        /// when this process exits (it logs target_exited and exits 0).</summary>
        public void StopShipper()
        {
            if (shipper != null)
            {
                try
                {
                    if (!shipper.HasExited)
                    {
                        // Unsent batches stay in the spool and are retried the
                        // next time a shipper runs with the same spool.
                        shipper.Kill();
                    }
                }
                catch (InvalidOperationException)
                {
                }
                shipper.Dispose();
                shipper = null;
            }
        }

        private void Update()
        {
            if (collector == null || Time.unscaledTime < nextPoll)
            {
                return;
            }
            nextPoll = Time.unscaledTime + 0.5f;
            ReadNewLogLines();

            if (collector.HasExited)
            {
                int code = collector.ExitCode;
                collector.Dispose();
                collector = null;
                // A collector that dies while the game runs is not a verdict:
                // the receiver will see the session go quiet and your server
                // policy decides. Show something to the player if you like.
                SetStatus(code == 0 ? TelemetryStatus.Exited : TelemetryStatus.Failed);
                CollectorExited?.Invoke(code, DescribeExitCode(code));
            }
        }

        private void OnApplicationQuit()
        {
            StopShipper();
        }

        private void ReadNewLogLines()
        {
            if (CollectorEventLogged == null || LogPath == null || !File.Exists(LogPath))
            {
                return;
            }
            try
            {
                // FileShare.ReadWrite | Delete: the collector keeps the file
                // open for writing and renames it when it rotates.
                using (var stream = new FileStream(
                    LogPath, FileMode.Open, FileAccess.Read,
                    FileShare.ReadWrite | FileShare.Delete))
                {
                    if (stream.Length < logOffset)
                    {
                        logOffset = 0; // rotated: start of the new segment
                        pending.Length = 0;
                    }
                    stream.Seek(logOffset, SeekOrigin.Begin);
                    var buffer = new byte[64 * 1024];
                    int read;
                    while ((read = stream.Read(buffer, 0, buffer.Length)) > 0)
                    {
                        logOffset += read;
                        // Records are ASCII-escaped JSON from the collector, but
                        // decode as UTF-8 anyway; a split multi-byte sequence
                        // would only garble a display string.
                        pending.Append(Encoding.UTF8.GetString(buffer, 0, read));
                    }
                }
            }
            catch (IOException)
            {
                return;
            }

            string text = pending.ToString();
            int end = text.LastIndexOf('\n');
            if (end < 0)
            {
                return;
            }
            pending.Remove(0, end + 1);
            foreach (string line in text.Substring(0, end).Split('\n'))
            {
                Match name = EventField.Match(line);
                if (!name.Success)
                {
                    continue;
                }
                Match severity = SeverityField.Match(line);
                CollectorEventLogged.Invoke(new CollectorEvent(
                    name.Groups[1].Value,
                    severity.Success ? severity.Groups[1].Value : "",
                    line.TrimEnd('\r')));
            }
        }

        private static string Resolve(string path)
        {
            // Application.streamingAssetsPath is a plain folder in a Windows
            // player (<Game>_Data/StreamingAssets), so an exe there can run.
            return Path.IsPathRooted(path) ? path : Path.Combine(Application.streamingAssetsPath, path);
        }

        private static System.Diagnostics.Process Launch(string fileName, List<string> arguments)
        {
            var startInfo = new System.Diagnostics.ProcessStartInfo
            {
                FileName = fileName,
                Arguments = JoinArguments(arguments),
                UseShellExecute = false,
                CreateNoWindow = true,
                WorkingDirectory = PlayerFolder,
            };
            try
            {
                return System.Diagnostics.Process.Start(startInfo);
            }
            catch (Exception error) // Win32Exception, InvalidOperationException
            {
                Debug.LogError("[Anticheat] cannot start " + fileName + ": " + error.Message);
                return null;
            }
        }

        // Quote each argument so that the C runtime's command-line parser
        // (wmain's argv) gets it back unchanged: wrap in quotes when needed,
        // double backslashes that precede a quote, and escape quotes.
        private static string JoinArguments(List<string> arguments)
        {
            var line = new StringBuilder();
            foreach (string argument in arguments)
            {
                if (line.Length > 0)
                {
                    line.Append(' ');
                }
                if (argument.Length > 0 && argument.IndexOfAny(new[] { ' ', '\t', '"' }) < 0)
                {
                    line.Append(argument);
                    continue;
                }
                line.Append('"');
                int backslashes = 0;
                foreach (char c in argument)
                {
                    if (c == '\\')
                    {
                        backslashes++;
                        continue;
                    }
                    line.Append('\\', c == '"' ? backslashes * 2 + 1 : backslashes);
                    backslashes = 0;
                    line.Append(c);
                }
                line.Append('\\', backslashes * 2);
                line.Append('"');
            }
            return line.ToString();
        }
#else
        // Other platforms, and the editor: a no-op with the same API.

        public bool StartSession(LaunchTicket ticket)
        {
            SetStatus(TelemetryStatus.Unsupported);
            return false;
        }

        public void StopShipper()
        {
        }
#endif

        private void SetStatus(TelemetryStatus status)
        {
            if (Status == status)
            {
                return;
            }
            Status = status;
            StatusChanged?.Invoke(status);
        }
    }
}
