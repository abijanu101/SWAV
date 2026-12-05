using System.Text.Json;

namespace SWAV.Core.Detectors.Dynamic;

/// <summary>
/// Parses Hayabusa's JSONL output (one JSON object per Sigma detection) into severity levels. The exact field layout
/// is profile- and version-dependent, so the severity is read tolerantly by trying a few key spellings; lines that
/// are not JSON objects (banners, blanks) are skipped. Confirmed against real Hayabusa output on the first live run.
/// </summary>
public static class HayabusaOutput
{
    private static readonly string[] LevelKeys = ["Level", "level", "Lvl", "severity", "Severity"];

    /// <summary>Extract the Sigma severity of every detection in a Hayabusa JSONL document, in order.</summary>
    public static IReadOnlyList<SigmaLevel> ReadLevels(string jsonl)
    {
        var levels = new List<SigmaLevel>();
        foreach (var line in jsonl.Split('\n'))
        {
            var trimmed = line.Trim();
            if (trimmed.Length == 0)
                continue;

            JsonElement root;
            try
            {
                using var doc = JsonDocument.Parse(trimmed);
                root = doc.RootElement.Clone();
            }
            catch (JsonException)
            {
                continue;   // not a JSON object (e.g. a banner line) — skip
            }

            if (root.ValueKind == JsonValueKind.Object && TryReadLevel(root) is { } level)
                levels.Add(level);
        }
        return levels;
    }

    private static SigmaLevel? TryReadLevel(JsonElement obj)
    {
        foreach (var key in LevelKeys)
            if (obj.TryGetProperty(key, out var value) &&
                value.ValueKind == JsonValueKind.String &&
                BehaviorScoring.ParseLevel(value.GetString()) is { } level)
                return level;
        return null;
    }
}
