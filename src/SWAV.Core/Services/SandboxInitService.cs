namespace SWAV.Core.Services;

public sealed class SandboxInitService(string runtimeDirectory, string toolsDirectory) : ISandboxInitService
{
    private readonly string _runtimeDirectory = runtimeDirectory;
    private readonly string _toolsDirectory = toolsDirectory;

    public Task<SandboxSession> LaunchAsync(CancellationToken cancellationToken = default)
        => throw new NotImplementedException();
}
