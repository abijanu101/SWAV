using System.Diagnostics;
using SWAV.Core.Network;

namespace SWAV.Runtime;

/// <summary>
/// Runs inside the sandbox: launches the sample, then connects to the host and streams status over the channel while
/// it observes the running process.
/// <para>
/// STUB SCORES: the sample is really launched and the run is tied to its lifecycle (heartbeats cease when it exits or
/// the analysis window elapses), but the Behavior/Memory values are still a hardcoded ramp until the real detectors
/// exist. Async because the real version is genuinely concurrent (two detector loops on interleaved intervals plus the
/// heartbeat sender) — here that shows up only as the delays between heartbeats; the wire calls are synchronous.
/// </para>
/// </summary>
public sealed class SwavRuntime(ISandboxChannel channel, Action<string>? log = null)
{
    // Hardcoded stand-in for what the Behavior/Memory detectors will eventually produce, indexed by heartbeat (clamped).
    private static readonly (double Behavior, double Memory)[] StubScores =
        [(0.2, 0.1), (0.5, 0.3), (0.8, 0.6)];

    public async Task RunAsync(string? samplePath, CancellationToken cancellationToken = default)
    {
        Log("connecting to host...");
        channel.Connect();
        Log("connected; sending Ready");
        channel.Send(SandboxMessage.Ready());

        using var runner = new SampleRunner(log);
        int? pid = samplePath is not null ? runner.Launch(samplePath) : null;
        if (pid is null)
            Log("no running sample to observe — reporting stub liveness only");

        // With a live process, heart-beat until it exits or the analysis window closes; without one, fall back to the
        // original fixed three-beat demo so a connectivity check stays quick.
        var maxBeats = pid is null ? StubScores.Length : int.MaxValue;

        var clock = Stopwatch.StartNew();
        var beat = 0;
        while (beat < maxBeats && clock.Elapsed < SandboxProtocol.MaxRunDuration)
        {
            await Task.Delay(SandboxProtocol.HeartbeatInterval, cancellationToken);

            var (behavior, memory) = StubScores[Math.Min(beat, StubScores.Length - 1)];
            channel.Send(SandboxMessage.Heartbeat(behavior, memory, clock.Elapsed.TotalSeconds));
            Log($"sent Heartbeat #{++beat}: behavior={behavior} memory={memory} pid={pid?.ToString() ?? "-"}");

            if (pid is not null && runner.HasExited)
            {
                Log("sample exited; ending analysis");
                break;
            }
        }

        channel.Send(SandboxMessage.Done(clock.Elapsed.TotalSeconds));
        Log("sent Done");
    }

    private void Log(string message) => log?.Invoke(message);
}
