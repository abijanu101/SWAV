namespace SWAV.Core.Network;

/// <summary>
/// Shared constants for the host↔sandbox channel. Both sides (host <c>DynamicDetectorService</c> and guest
/// <c>SWAV.Runtime</c>) compile against these so their timing and framing agree.
/// </summary>
public static class SandboxProtocol
{
    /// <summary>TCP port the host listens on and the guest dials (at its default gateway — see docs/wsb.md).</summary>
    public const int DefaultPort = 48654;

    /// <summary>How often the guest emits a heartbeat.</summary>
    public static readonly TimeSpan HeartbeatInterval = TimeSpan.FromSeconds(3);

    /// <summary>How long the host waits for <em>any</em> frame before declaring the VM dead and tearing it down.
    /// Comfortably larger than the interval so a CPU-contended sandbox is not falsely timed out.</summary>
    public static readonly TimeSpan HeartbeatTimeout = TimeSpan.FromSeconds(15);

    /// <summary>Upper bound on how long the guest observes a sample before it stops on its own and sends Done — the
    /// analysis window. The guest keeps heart-beating throughout, so this is safely longer than
    /// <see cref="HeartbeatTimeout"/>; a sample that exits sooner ends the run early.</summary>
    public static readonly TimeSpan MaxRunDuration = TimeSpan.FromSeconds(30);

    /// <summary>Hard cap on a single frame's payload, so a corrupt length prefix cannot force a huge allocation.</summary>
    public const int MaxMessageBytes = 64 * 1024;
}
