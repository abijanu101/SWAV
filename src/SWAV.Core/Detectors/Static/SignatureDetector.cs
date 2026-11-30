using SWAV.Core.Models;

namespace SWAV.Core.Detectors.Static;

/// <summary>Full signature (hash) match against known-malicious samples.</summary>
public sealed class SignatureDetector : IStaticDetector
{
    public string Name => "Signature";

    public Task<DetectorVerdict> AnalyzeAsync(Sample sample, CancellationToken cancellationToken = default)
        => throw new NotImplementedException();
}
