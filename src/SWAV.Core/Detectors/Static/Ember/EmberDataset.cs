using System.Text.Json;

namespace SWAV.Core.Detectors.Static.Ember;

/// <summary>
/// Reads EMBER raw-feature JSONL (one JSON object per line) into labelled model rows. Each object carries a
/// <c>histogram</c> (256 ints), a <c>byteentropy</c> (256 ints) and a <c>label</c> (0 benign, 1 malicious, -1
/// unlabelled). Unlabelled rows are skipped. The byte-level groups are read directly and normalised the same way
/// <see cref="EmberFeatures.Extract"/> normalises them at inference, so training and inference features match.
/// </summary>
public static class EmberDataset
{
    public static IEnumerable<EmberModel.Row> ReadJsonl(string path, int? maxRows = null)
    {
        var count = 0;
        foreach (var line in File.ReadLines(path))
        {
            if (maxRows is { } cap && count >= cap)
                yield break;
            if (string.IsNullOrWhiteSpace(line))
                continue;

            using var doc = JsonDocument.Parse(line);
            var root = doc.RootElement;

            var label = root.GetProperty("label").GetInt32();
            if (label != 0 && label != 1)
                continue;   // unlabelled (-1)

            var histogram = ReadIntArray(root, "histogram");
            var byteEntropy = ReadIntArray(root, "byteentropy");
            if (histogram.Length != 256 || byteEntropy.Length != 256)
                continue;

            yield return new EmberModel.Row
            {
                Features = EmberFeatures.FromRawCounts(histogram, byteEntropy),
                Label = label == 1,
            };
            count++;
        }
    }

    private static int[] ReadIntArray(JsonElement root, string name)
    {
        if (!root.TryGetProperty(name, out var array) || array.ValueKind != JsonValueKind.Array)
            return [];

        var result = new int[array.GetArrayLength()];
        var i = 0;
        foreach (var element in array.EnumerateArray())
            result[i++] = element.GetInt32();
        return result;
    }
}
