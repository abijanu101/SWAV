using SWAV.Core.Models;

namespace SWAV.Core.Services;

/// <summary>Host-side dynamic stage: launches the sandbox, consumes the runtime's heartbeat stream, and resolves a
/// verdict. Synchronous — it is a single sequential loop (only the in-sandbox runtime is concurrent).</summary>
public interface IDynamicDetectorService
{
    ScanResult Scan(Sample sample, CancellationToken cancellationToken = default);
}
