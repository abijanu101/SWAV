using SWAV.Core.Models;

namespace SWAV.Core.Detectors.Static;

/// <summary>Fuzzy hash similarity against known-malicious samples using ssdeep.</summary>
public sealed class SsdeepDetector : IStaticDetector
{
    public string Name => "ssdeep";

    public Task<DetectorVerdict> AnalyzeAsync(Sample sample, CancellationToken cancellationToken = default)
        => throw new NotImplementedException();
}
