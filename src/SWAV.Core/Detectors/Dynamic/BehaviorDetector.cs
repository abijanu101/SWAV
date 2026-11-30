using SWAV.Core.Models;

namespace SWAV.Core.Detectors.Dynamic;

/// <summary>Sysmon events matched against the Sigma ruleset via Hayabusa.</summary>
public sealed class BehaviorDetector : IDynamicDetector
{
    public string Name => "Behavior";

    public Task<DetectorVerdict> AnalyzeAsync(int processId, CancellationToken cancellationToken = default)
        => throw new NotImplementedException();
}
