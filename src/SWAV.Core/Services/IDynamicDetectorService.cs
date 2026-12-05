using SWAV.Core.Models;
using SWAV.Core.Numerics;

namespace SWAV.Core.Services;

/// <summary>Host-side dynamic stage: launches the sandbox, consumes the runtime's heartbeat stream, and resolves a
/// verdict, starting from the static stage's posterior (<c>prior</c>). Synchronous — it is a single sequential loop
/// (only the in-sandbox runtime is concurrent).</summary>
public interface IDynamicDetectorService
{
    ScanResult Scan(Sample sample, double prior = RiskScore.BasePrior, CancellationToken cancellationToken = default);
}
