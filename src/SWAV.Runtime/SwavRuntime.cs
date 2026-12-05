using System.Diagnostics;
using SWAV.Core.Detectors.Dynamic;
using SWAV.Core.Network;

namespace SWAV.Runtime;

/// <summary>
/// Runs inside the sandbox as a pure <em>sensor</em>. For each staged sample it launches the sample, captures its
/// behavior as a scoped Sysmon <c>.evtx</c> (named after the sample), and ships that to the host via the mapped diag
/// folder. It never runs the analysis tools or scores — the host does that (Hayabusa, Volatility) after the run.
/// Running every sample in the mapped folder in one boot is what makes batch evaluation cheap: the ~minute of
/// boot + Sysmon install is paid once for the whole batch. A single-sample run is just a batch of one.
/// <para>
/// Async because capture runs <em>concurrently</em> with the heartbeat sender: an export (and a future memory dump)
/// can take longer than the host watchdog, so the runtime keeps beating liveness until each artifact is ready.
/// </para>
/// </summary>
public sealed class SwavRuntime(
    ISandboxChannel channel,
    Action<string>? log = null,
    SysmonScopeExporter? sysmonExporter = null,
    MemoryDumper? memoryDumper = null)
{
    public async Task RunAsync(IReadOnlyList<string> samplePaths, CancellationToken cancellationToken = default)
    {
        Log("connecting to host...");
        channel.Connect();
        Log($"connected; sending Ready ({samplePaths.Count} sample(s) to run)");
        channel.Send(SandboxMessage.Ready());

        var clock = Stopwatch.StartNew();
        var beat = 0;
        void Beat(string phase)
        {
            channel.Send(SandboxMessage.Heartbeat(clock.Elapsed.TotalSeconds, phase));
            Log($"heartbeat #{++beat}: {phase} (t={clock.Elapsed.TotalSeconds:F1}s)");
        }

        var artifacts = new List<string>();
        for (var i = 0; i < samplePaths.Count; i++)
        {
            var samplePath = samplePaths[i];
            var stem = Path.GetFileNameWithoutExtension(samplePath);
            var label = $"{stem} ({i + 1}/{samplePaths.Count})";

            var artifact = await RunOneAsync(samplePath, stem, label, clock, Beat, cancellationToken);
            if (artifact is not null)
                artifacts.Add(artifact);
        }

        // A full RAM image is system-wide and cannot be scoped per process, so it is captured once at the end of the
        // run (after every sample has acted). The host analyses it with Volatility.
        var memoryImage = await CaptureMemoryAsync(Beat, cancellationToken);
        if (memoryImage is not null)
            artifacts.Add(memoryImage);

        channel.Send(SandboxMessage.Done(clock.Elapsed.TotalSeconds, artifacts));
        Log($"sent Done (artifacts: {(artifacts.Count == 0 ? "none" : string.Join(", ", artifacts))})");
    }

    private async Task<string?> CaptureMemoryAsync(Action<string> beat, CancellationToken ct)
    {
        if (memoryDumper is not { IsAvailable: true })
            return null;

        Log("capturing full RAM image...");
        var dump = memoryDumper.DumpAsync(ct);
        while (!dump.IsCompleted)
        {
            var done = await Task.WhenAny(dump, Task.Delay(SandboxProtocol.HeartbeatInterval, ct));
            if (done != dump) beat("dumping memory");
        }

        return await dump is { } path ? Path.GetFileName(path) : null;
    }

    private async Task<string?> RunOneAsync(
        string samplePath, string stem, string label, Stopwatch clock, Action<string> beat, CancellationToken ct)
    {
        using var runner = new SampleRunner(log);
        int? pid = runner.Launch(samplePath);

        // Phase A — let the sample act, until it exits or its share of the analysis window closes.
        var started = clock.Elapsed;
        while (clock.Elapsed - started < SandboxProtocol.MaxRunDuration)
        {
            await Task.Delay(SandboxProtocol.HeartbeatInterval, ct);
            beat($"running {label}");
            if (pid is not null && runner.HasExited) { Log($"{stem}: sample exited"); break; }
            if (pid is null) break;   // could not launch — nothing to observe
        }

        if (sysmonExporter is null || pid is null)
            return null;

        // Phase B — capture the sample's scoped subtree log, heart-beating throughout so the watchdog never trips.
        Log($"{stem}: capturing Sysmon subtree log...");
        var export = sysmonExporter.ExportAsync(pid.Value, SysmonScopeExporter.ScopedLogFileName(stem), ct);
        while (!export.IsCompleted)
        {
            var done = await Task.WhenAny(export, Task.Delay(SandboxProtocol.HeartbeatInterval, ct));
            if (done != export) beat($"capturing {label}");
        }

        return await export is { } path ? Path.GetFileName(path) : null;
    }

    private void Log(string message) => log?.Invoke(message);
}
