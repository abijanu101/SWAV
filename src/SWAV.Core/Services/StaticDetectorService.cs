using SWAV.Core.Detectors;
using SWAV.Core.Models;

namespace SWAV.Core.Services;

public sealed class StaticDetectorService(IEnumerable<IStaticDetector> detectors, double denyThreshold) : IStaticDetectorService
{
    private readonly IReadOnlyList<IStaticDetector> _detectors = [.. detectors];
    private readonly double _denyThreshold = denyThreshold;

    public Task<ScanResult> ScanAsync(Sample sample, CancellationToken cancellationToken = default)
        => throw new NotImplementedException();
}
