using System.Security.Cryptography;
using SWAV.Core.Models;

namespace SWAV.Core.Detectors.Static;

/// <summary>
/// Full signature match: the SHA-256 of the sample against a database of known-malicious hashes. Exact by design,
/// so it is brittle to any byte change (a repack, an appended byte) — which is precisely what the fuzzy and ML
/// detectors exist to cover.
/// </summary>
public sealed class SignatureDetector(string signatureDatabasePath) : IStaticDetector
{
    // Known-malicious SHA-256 hashes (hex), loaded once on first use.
    private readonly Lazy<HashSet<string>> _knownBad = new(() => LoadDatabase(signatureDatabasePath));

    public string Name => "Signature";

    public async Task<DetectorVerdict> AnalyzeAsync(Sample sample, CancellationToken cancellationToken = default)
    {
        if (!File.Exists(sample.Path))
            return DetectorVerdict.Definitive(Name, false);

        await using var stream = File.OpenRead(sample.Path);
        var hash = Convert.ToHexStringLower(await SHA256.HashDataAsync(stream, cancellationToken));
        return DetectorVerdict.Definitive(Name, _knownBad.Value.Contains(hash));
    }

    /// <summary>SHA-256 of a file as lower-case hex — used to build a signature database from known positives.</summary>
    public static string ComputeHash(string path)
    {
        using var stream = File.OpenRead(path);
        return Convert.ToHexStringLower(SHA256.HashData(stream));
    }

    // One hash per line; blank lines and '#' comments ignored. A missing database means nothing matches.
    private static HashSet<string> LoadDatabase(string path)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (!File.Exists(path))
            return set;

        foreach (var raw in File.ReadLines(path))
        {
            var line = raw.Trim();
            if (line.Length > 0 && !line.StartsWith('#'))
                set.Add(line);
        }
        return set;
    }
}
