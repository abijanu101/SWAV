using SSDEEP.NET;
using SWAV.Core.Models;

namespace SWAV.Core.Detectors.Static;

/// <summary>
/// Fuzzy-hash similarity: computes the sample's ssdeep (context-triggered piecewise hash) and compares it against
/// a database of known-malicious fuzzy hashes. Unlike the exact signature match, this fires on <em>near</em>
/// duplicates — repacked or lightly mutated variants of a known-bad file — scoring 0-100 similarity; a score at
/// or above <paramref name="similarityThreshold"/> is a hit.
/// </summary>
public sealed class SsdeepDetector(string fuzzyDatabasePath, int similarityThreshold = 70) : IStaticDetector
{
    private readonly Lazy<IReadOnlyList<string>> _knownBad = new(() => LoadDatabase(fuzzyDatabasePath));

    public string Name => "ssdeep";

    public async Task<DetectorVerdict> AnalyzeAsync(Sample sample, CancellationToken cancellationToken = default)
    {
        if (!File.Exists(sample.Path))
            return DetectorVerdict.Definitive(Name, false);

        var hash = await Task.Run(() => ComputeHash(sample.Path), cancellationToken);
        if (string.IsNullOrEmpty(hash))
            return DetectorVerdict.Definitive(Name, false);

        var best = 0;
        foreach (var known in _knownBad.Value)
        {
            cancellationToken.ThrowIfCancellationRequested();
            best = Math.Max(best, Similarity(hash, known));
            if (best >= similarityThreshold)
                break;
        }
        return DetectorVerdict.Definitive(Name, best >= similarityThreshold);

        // ssdeep only compares hashes of compatible block sizes; SSDEEP.NET throws when they are too far apart
        // (e.g. a tiny file vs a large one). That just means "not similar", so treat it as a score of 0.
        static int Similarity(string a, string b)
        {
            try { return Comparer.Compare(a, b); }
            catch { return 0; }
        }
    }

    /// <summary>The ssdeep hash of a file (null if the file is too small to hash) — used to build a fuzzy database.</summary>
    public static string? ComputeHash(string path) => ComputeHash(File.ReadAllBytes(path));

    /// <summary>The ssdeep hash of a byte buffer (null if too small to hash).</summary>
    public static string? ComputeHash(byte[] bytes) => Hasher.HashBuffer(bytes, bytes.Length, FuzzyHashMode.None);

    // One ssdeep hash per line; blank lines and '#' comments ignored. A missing database means nothing matches.
    private static IReadOnlyList<string> LoadDatabase(string path)
    {
        if (!File.Exists(path))
            return [];

        return [.. File.ReadLines(path)
            .Select(line => line.Trim())
            .Where(line => line.Length > 0 && !line.StartsWith('#'))];
    }
}
