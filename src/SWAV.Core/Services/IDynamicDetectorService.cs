using SWAV.Core.Models;

namespace SWAV.Core.Services;

/// <summary>Manages the sandbox VM and aggregates the verdicts it reports (host-side logic).</summary>
public interface IDynamicDetectorService
{
    Task<ScanResult> ScanAsync(Sample sample, CancellationToken cancellationToken = default);
}
