using SWAV.Core.Services;

namespace SWAV.Runtime;

/// <summary>Runs inside the sandbox: receives the sample, launches it, and streams detector verdicts to the host.</summary>
public sealed class SwavRuntime(ISandboxCommService comm, ISandboxDetectorService detector)
{
    private readonly ISandboxCommService _comm = comm;
    private readonly ISandboxDetectorService _detector = detector;

    public Task RunAsync(CancellationToken cancellationToken = default)
        => throw new NotImplementedException();
}
