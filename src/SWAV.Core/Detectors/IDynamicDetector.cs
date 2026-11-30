using SWAV.Core.Models;

namespace SWAV.Core.Detectors;

/// <summary>A detector that observes a running process inside the sandbox.</summary>
public interface IDynamicDetector
{
    string Name { get; }

    Task<DetectorVerdict> AnalyzeAsync(int processId, CancellationToken cancellationToken = default);
}
