namespace SWAV.Core.Network;

/// <summary>
/// Guest-side channel: <c>SWAV.Runtime</c> connects to the host and sends it status messages
/// (<see cref="SandboxMessage"/>). Synchronous — the wire I/O blocks; only the runtime's own orchestration is async,
/// and it drives this from its single sender loop. All traffic is guest → host (the host never replies on this
/// channel; verdicts and stopping are its job, done by tearing the VM down).
/// </summary>
public interface ISandboxChannel : IDisposable
{
    /// <summary>Dial the host and establish the connection. Blocks until connected or it fails.</summary>
    void Connect();

    /// <summary>Send one message to the host.</summary>
    void Send(SandboxMessage message);
}
