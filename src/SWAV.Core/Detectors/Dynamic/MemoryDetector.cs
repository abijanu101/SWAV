using SWAV.Core.Models;

namespace SWAV.Core.Detectors.Dynamic;

/// <summary>WinPmem memory dump analysed with Volatility (windows.malfind, windows.yarascan).</summary>
public sealed class MemoryDetector : IDynamicDetector
{
    public string Name => "Memory";

    public Task<DetectorVerdict> AnalyzeAsync(int processId, CancellationToken cancellationToken = default)
        => throw new NotImplementedException();
}
