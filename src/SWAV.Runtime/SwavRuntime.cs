using System.Diagnostics;
using SWAV.Core.Network;

namespace SWAV.Runtime;

/// <summary>
/// Runs inside the sandbox: connects to the host and streams status over the channel.
/// <para>
/// STUB: sends a fixed <c>Ready → Heartbeat ×3 → Done</c> pattern with hardcoded, rising scores, to prove the
/// host↔sandbox channel end-to-end before any real detectors exist. Async because the real version is genuinely
/// concurrent (two detector loops on interleaved intervals plus the heartbeat sender) — here that shows up only as
/// the delays between heartbeats; the wire calls themselves are synchronous.
/// </para>
/// </summary>
public sealed class SwavRuntime(ISandboxChannel channel, Action<string>? log = null)
{
    // Hardcoded stand-in for what the Behavior/Memory detectors will eventually produce.
    private static readonly (double Behavior, double Memory)[] StubScores =
        [(0.2, 0.1), (0.5, 0.3), (0.8, 0.6)];

    public async Task RunAsync(CancellationToken cancellationToken = default)
    {
        Log("connecting to host...");
        channel.Connect();
        Log("connected; sending Ready");
        channel.Send(SandboxMessage.Ready());

        var clock = Stopwatch.StartNew();
        for (var i = 0; i < StubScores.Length; i++)
        {
            await Task.Delay(SandboxProtocol.HeartbeatInterval, cancellationToken);
            var (behavior, memory) = StubScores[i];
            channel.Send(SandboxMessage.Heartbeat(behavior, memory, clock.Elapsed.TotalSeconds));
            Log($"sent Heartbeat #{i + 1}: behavior={behavior} memory={memory}");
        }

        channel.Send(SandboxMessage.Done(clock.Elapsed.TotalSeconds));
        Log("sent Done");
    }

    private void Log(string message) => log?.Invoke(message);
}
