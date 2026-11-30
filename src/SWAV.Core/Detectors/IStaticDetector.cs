using SWAV.Core.Models;

namespace SWAV.Core.Detectors;

/// <summary>A detector that inspects a sample on the host without executing it.</summary>
public interface IStaticDetector
{
    string Name { get; }

    Task<DetectorVerdict> AnalyzeAsync(Sample sample, CancellationToken cancellationToken = default);
}
