using SWAV.Core.Models;

namespace SWAV.Core.Services;

/// <summary>Owns and orchestrates all on-host detectors.</summary>
public interface IStaticDetectorService
{
    ScanResult Scan(Sample sample, CancellationToken cancellationToken = default);
}
