using SWAV.Core.Models;

namespace SWAV.Core.Services;

/// <summary>Owns and orchestrates all on-host detectors.</summary>
public interface IStaticDetectorService
{
    Task<ScanResult> ScanAsync(Sample sample, CancellationToken cancellationToken = default);
}
