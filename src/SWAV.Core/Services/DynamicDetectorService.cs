using SWAV.Core.Models;

namespace SWAV.Core.Services;

public sealed class DynamicDetectorService(
    ISandboxInitService sandboxInit,
    ISandboxCommService sandboxComm,
    double denyThreshold,
    TimeSpan timeout) : IDynamicDetectorService
{
    private readonly ISandboxInitService _sandboxInit = sandboxInit;
    private readonly ISandboxCommService _sandboxComm = sandboxComm;
    private readonly double _denyThreshold = denyThreshold;
    private readonly TimeSpan _timeout = timeout;

    public Task<ScanResult> ScanAsync(Sample sample, CancellationToken cancellationToken = default)
        => throw new NotImplementedException();
}
