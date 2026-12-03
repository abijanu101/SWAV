namespace SWAV.Core.Detectors.Static.Ember;

/// <summary>
/// The LIEF-free subset of EMBER's PE features: the byte histogram (256) and the byte-entropy histogram (256),
/// each normalised by its own sum, concatenated into a 512-float vector. These two groups are computed purely from
/// the raw bytes, so they can be read straight from EMBER's raw-feature JSONL at training time
/// (<see cref="FromRawCounts"/>) and recomputed identically from a PE at inference time (<see cref="Extract"/>) —
/// giving exact train/inference parity without LIEF or Python. (The full EMBER model adds header/section/import
/// groups that need a PE parser; those are out of scope here.)
/// </summary>
public static class EmberFeatures
{
    public const int FeatureCount = 512;

    private const int EntropyWindow = 2048;
    private const int EntropyStep = 1024;

    /// <summary>Extract the 512-feature vector from a file's raw bytes (inference path).</summary>
    public static float[] Extract(byte[] data)
    {
        var histogram = new int[256];
        foreach (var b in data)
            histogram[b]++;

        return Combine(histogram, ByteEntropyCounts(data));
    }

    /// <summary>Build the 512-feature vector from EMBER's precomputed raw counts (training path).</summary>
    public static float[] FromRawCounts(int[] histogram, int[] byteEntropy)
    {
        ArgumentOutOfRangeException.ThrowIfNotEqual(histogram.Length, 256);
        ArgumentOutOfRangeException.ThrowIfNotEqual(byteEntropy.Length, 256);
        return Combine(histogram, byteEntropy);
    }

    private static float[] Combine(int[] histogram, int[] byteEntropy)
    {
        var vector = new float[FeatureCount];
        Normalize(histogram, vector, 0);
        Normalize(byteEntropy, vector, 256);
        return vector;
    }

    // Normalize counts by their sum into dest[offset..]; all-zero counts stay zero.
    private static void Normalize(int[] counts, float[] dest, int offset)
    {
        long sum = 0;
        foreach (var c in counts)
            sum += c;
        if (sum == 0)
            return;

        for (var i = 0; i < counts.Length; i++)
            dest[offset + i] = (float)(counts[i] / (double)sum);
    }

    // EMBER's byte-entropy histogram: slide a 2048-byte window (step 1024); for each window take the 16-bin
    // histogram of high nibbles, derive a coarse entropy bin [0,15] from it, and accumulate the 16 counts into
    // that row of a 16x16 grid. Returns the grid flattened to 256 ints. Matches ember.features.ByteEntropyHistogram.
    private static int[] ByteEntropyCounts(byte[] data)
    {
        var output = new int[256];

        if (data.Length < EntropyWindow)
        {
            AccumulateWindow(data, 0, data.Length, output);
        }
        else
        {
            for (var start = 0; start + EntropyWindow <= data.Length; start += EntropyStep)
                AccumulateWindow(data, start, EntropyWindow, output);
        }

        return output;
    }

    private static void AccumulateWindow(byte[] data, int start, int length, int[] output)
    {
        var c = new int[16];
        for (var i = 0; i < length; i++)
            c[data[start + i] >> 4]++;

        // Entropy of the high-nibble distribution; p is divided by the nominal window size, as in EMBER.
        var h = 0.0;
        for (var j = 0; j < 16; j++)
        {
            if (c[j] == 0)
                continue;
            var p = c[j] / (double)EntropyWindow;
            h += -p * Math.Log2(p);
        }
        h *= 2.0;                       // 16 bins -> max entropy 4 bits; scale to [0,8]

        var bin = (int)(h * 2.0);       // [0,16]
        if (bin > 15)
            bin = 15;

        for (var j = 0; j < 16; j++)
            output[bin * 16 + j] += c[j];
    }
}
