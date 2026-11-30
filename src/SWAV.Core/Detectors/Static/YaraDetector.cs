using SWAV.Core.Models;

namespace SWAV.Core.Detectors.Static;

/// <summary>YARA rule-based pattern matching.</summary>
public sealed class YaraDetector : IStaticDetector
{
    public string Name => "YARA";

    public Task<DetectorVerdict> AnalyzeAsync(Sample sample, CancellationToken cancellationToken = default)
        => throw new NotImplementedException();
}
