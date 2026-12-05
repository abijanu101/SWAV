using SWAV.Core.Models;

namespace SWAV.Core.Services.Sandbox;

/// <summary>Owns and orchestrates all dynamic detectors (sandbox-side logic).</summary>
public interface ISandboxDetectorService
{
    /// <summary>Runs the detectors against the process on their interleaved schedules, yielding each verdict as it is produced.</summary>
    IAsyncEnumerable<DetectorVerdict> AnalyzeAsync(int processId, CancellationToken cancellationToken = default);
}
