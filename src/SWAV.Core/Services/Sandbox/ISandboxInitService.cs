using SWAV.Core.Models;
using SWAV.Core.Network;

namespace SWAV.Core.Services.Sandbox;

/// <summary>Creates and initializes the Windows Sandbox environment for one sample.</summary>
public interface ISandboxInitService
{
    /// <summary>Stage the sample, build the <c>.wsb</c> configuration, and launch the sandbox — which boots into
    /// SWAV.Runtime. Returns a <see cref="SandboxSession"/> the host disposes to tear the VM down.</summary>
    SandboxSession Launch(Sample sample, CancellationToken cancellationToken = default);
}
