namespace SWAV.Core.Services;

/// <summary>Creates and initializes the Windows Sandbox environment.</summary>
public interface ISandboxInitService
{
    /// <summary>Builds the .wsb configuration and launches the sandbox, which boots into SWAV Runtime.</summary>
    Task<SandboxSession> LaunchAsync(CancellationToken cancellationToken = default);
}
