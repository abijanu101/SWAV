using SWAV.Core.Detectors;
using SWAV.Core.Models;

namespace SWAV.Core.Services.Sandbox;

public sealed class SandboxDetectorService(IEnumerable<IDynamicDetector> detectors, TimeSpan interval) : ISandboxDetectorService
{
    private readonly IReadOnlyList<IDynamicDetector> _detectors = [.. detectors];
    private readonly TimeSpan _interval = interval;

    public IAsyncEnumerable<DetectorVerdict> AnalyzeAsync(int processId, CancellationToken cancellationToken = default)
        => throw new NotImplementedException();
}
