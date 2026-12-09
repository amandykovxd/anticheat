// SPDX-License-Identifier: MIT
// Anticheat Telemetry Unity example. EXAMPLE, NOT A PRODUCTION SDK.

using System;
using UnityEngine;

namespace AnticheatTelemetry
{
    /// <summary>
    /// What your game backend hands to the client before a match: the reply of
    /// the receiver's POST /v1/attestations/challenges, plus the collector ID the
    /// backend asked for. Field names match the JSON that
    /// integrations/backend/game_backend.py returns, so JsonUtility can parse it.
    /// The client never creates or chooses these values itself.
    /// </summary>
    [Serializable]
    public sealed class LaunchTicket
    {
        public string collector_id;
        public string challenge_id; // 32 lowercase hex
        public string nonce;        // 64 lowercase hex, single use
        public string session_id;   // 32 lowercase hex, reserved server session
        public long expires_at_ms;  // the receiver refuses the ticket after this

        public static LaunchTicket FromJson(string json)
        {
            return JsonUtility.FromJson<LaunchTicket>(json);
        }

        /// <summary>
        /// The collector exits with code 2 (usage) when these lengths are wrong,
        /// so check them before starting it.
        /// </summary>
        public bool IsWellFormed()
        {
            return !string.IsNullOrEmpty(collector_id) &&
                   IsHex(challenge_id, 32) &&
                   IsHex(nonce, 64) &&
                   IsHex(session_id, 32);
        }

        private static bool IsHex(string value, int length)
        {
            if (value == null || value.Length != length)
            {
                return false;
            }
            foreach (char c in value)
            {
                bool digit = c >= '0' && c <= '9';
                bool lower = c >= 'a' && c <= 'f';
                if (!digit && !lower)
                {
                    return false;
                }
            }
            return true;
        }
    }

    public enum TelemetryStatus
    {
        /// <summary>Not a Windows standalone player (editor, other platforms).</summary>
        Unsupported,
        /// <summary>No session started yet.</summary>
        Idle,
        /// <summary>The collector sidecar is running.</summary>
        Running,
        /// <summary>The collector exited with code 0.</summary>
        Exited,
        /// <summary>The collector could not start or exited with an error code.</summary>
        Failed,
    }

    /// <summary>
    /// One record from the collector's local JSONL log, for display or
    /// diagnostics only. The game process is untrusted: never ban, kick or
    /// trust a player based on this; the server decides from the shipped,
    /// hash-chained copy.
    /// </summary>
    public readonly struct CollectorEvent
    {
        public readonly string Name;     // e.g. "target_opened", "scan_completed"
        public readonly string Severity; // info, low, medium, high
        public readonly string RawLine;

        public CollectorEvent(string name, string severity, string rawLine)
        {
            Name = name;
            Severity = severity;
            RawLine = rawLine;
        }
    }
}
