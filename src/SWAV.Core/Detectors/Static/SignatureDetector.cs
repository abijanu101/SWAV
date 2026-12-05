using System.Security.Cryptography;
using SWAV.Core.Models;

namespace SWAV.Core.Detectors.Static;

public sealed class SignatureDetector(string signatureDatabasePath) : IStaticDetector
{
    private readonly Lazy<HashSet<string>> _knownBad = new(() => LoadDatabase(signatureDatabasePath));
    public string Name => "Signature";

    public DetectorVerdict Analyze(Sample sample, CancellationToken cancellationToken = default)
    {
        if (!File.Exists(sample.Path))
            return DetectorVerdict.Definitive(Name, false);

        cancellationToken.ThrowIfCancellationRequested();
        var hash = ComputeHash(sample.Path);
        return DetectorVerdict.Definitive(Name, _knownBad.Value.Contains(hash));
    }

    public static string ComputeHash(string path)
    {
        using var stream = File.OpenRead(path);
        return Convert.ToHexStringLower(SHA256.HashData(stream));
    }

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
