using SWAV.Core.Network;

namespace SWAV.Core.Services.Sandbox;

/// <summary>Creates and initializes the Windows Sandbox environment for one run (one or many samples).</summary>
public interface ISandboxInitService
{
    /// <summary>Stage the sample executables, build the <c>.wsb</c> configuration, and launch the sandbox — which boots
    /// into SWAV.Runtime and runs every staged sample in turn. Returns a <see cref="SandboxSession"/> the host disposes
    /// to tear the VM down.</summary>
    SandboxSession Launch(IReadOnlyList<string> sampleExePaths, CancellationToken cancellationToken = default);
}
