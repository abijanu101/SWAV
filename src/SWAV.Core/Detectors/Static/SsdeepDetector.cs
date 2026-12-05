using SSDEEP.NET;
using SWAV.Core.Models;

namespace SWAV.Core.Detectors.Static;

public sealed class SsdeepDetector(string fuzzyDatabasePath, int similarityThreshold = 70) : IStaticDetector
{
    private readonly Lazy<IReadOnlyList<string>> _knownBad = new(() => LoadDatabase(fuzzyDatabasePath));
    public string Name => "ssdeep";

    public DetectorVerdict Analyze(Sample sample, CancellationToken cancellationToken = default)
    {
        if (!File.Exists(sample.Path))
            return DetectorVerdict.Definitive(Name, false);

        var hash = ComputeHash(sample.Path);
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

    public static string? ComputeHash(byte[] bytes) => Hasher.HashBuffer(bytes, bytes.Length, FuzzyHashMode.None);

    private static IReadOnlyList<string> LoadDatabase(string path)
    {
        if (!File.Exists(path))
            return [];

        return [.. File.ReadLines(path)
            .Select(line => line.Trim())
            .Where(line => line.Length > 0 && !line.StartsWith('#'))];
    }
}
