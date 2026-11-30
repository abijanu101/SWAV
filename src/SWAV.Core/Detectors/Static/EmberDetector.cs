using SWAV.Core.Models;

namespace SWAV.Core.Detectors.Static;

/// <summary>PE-feature based ML classifier trained on EMBER.</summary>
public sealed class EmberDetector : IStaticDetector
{
    public string Name => "EMBER";

    public Task<DetectorVerdict> AnalyzeAsync(Sample sample, CancellationToken cancellationToken = default)
        => throw new NotImplementedException();
}
