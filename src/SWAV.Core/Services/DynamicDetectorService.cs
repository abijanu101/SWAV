using SWAV.Core.Detectors.Dynamic;
using SWAV.Core.Models;
using SWAV.Core.Network;
using SWAV.Core.Numerics;
using SWAV.Core.Services.Sandbox;

namespace SWAV.Core.Services;

/// <summary>
/// Host-side dynamic stage. Launches the sandbox, accepts the runtime's connection, and reads its heartbeat stream for
/// liveness only (the guest is a pure sensor). When the run completes it reads the artifacts the guest shipped back to
/// the mapped diag folder and runs the analysis tools on the host — Hayabusa for behavior now, Volatility for memory
/// once #3 lands — folding each score into a running risk the same log-odds way the static stage does, then decides the
/// verdict. The host owns the analysis, the verdict, and the stopping (see docs/wsb.md). Synchronous; only the
/// in-sandbox runtime is concurrent.
/// </summary>
public sealed class DynamicDetectorService(
    ISandboxInitService sandboxInit,
    BehaviorAnalyzer? behaviorAnalyzer = null,
    int port = SandboxProtocol.DefaultPort,
    TimeSpan? acceptTimeout = null,
    double denyThreshold = 0.8) : IDynamicDetectorService
{
    private readonly TimeSpan _acceptTimeout = acceptTimeout ?? TimeSpan.FromSeconds(60);
    private const double StubMemory = 0.1;   // host-side Volatility analysis pending (#3)

    public ScanResult Scan(Sample sample, CancellationToken cancellationToken = default)
        => ScanBatch([sample], cancellationToken)[0];

    /// <summary>
    /// Run many samples in a single sandbox boot — amortising the ~minute of boot + Sysmon install across the whole
    /// batch. The runtime runs each staged sample in turn and ships one scoped Sysmon log per sample; the host analyses
    /// each on its own hardware. Results are returned in the same order as <paramref name="samples"/>.
    /// </summary>
    public IReadOnlyList<ScanResult> ScanBatch(IReadOnlyList<Sample> samples, CancellationToken cancellationToken = default)
    {
        if (samples.Count == 0) return [];

        // Listen before launching, so a fast-booting runtime's connection is already queued when we accept.
        using var listener = new SandboxChannelListener(port);
        listener.Start();
        using var session = sandboxInit.Launch([.. samples.Select(s => s.Path)], cancellationToken);

        if (!listener.AcceptOne(_acceptTimeout))
        {
            Console.WriteLine("[dynamic] runtime never connected within the accept window.");
            PrintRuntimeLog(session);
            // Inconclusive for every sample: the static prior stands.
            return [.. samples.Select(s => new ScanResult(s, Verdict.Allow, [], RiskScore.BasePrior))];
        }

        var telemetry = ReadTelemetry(listener);
        PrintRuntimeLog(session);

        if (!telemetry.CompletedCleanly)
            Console.WriteLine("[dynamic] run did not complete cleanly — analysing whatever artifacts arrived.");

        // Host-side analysis of the per-sample artifacts the guest shipped to the mapped diag folder.
        var diag = session.StagingDirectory is { } staging ? Path.Combine(staging, "diag") : null;
        return [.. samples.Select(sample =>
        {
            var stem = Path.GetFileNameWithoutExtension(sample.Path);
            var behavior = AnalyzeBehavior(diag, stem);
            double? memory = StubMemory;   // host-side Volatility on the shipped memory dump — #3
            return Aggregate(sample, behavior, memory, denyThreshold);
        })];
    }

    /// <summary>Read the runtime's stream to its end (Done, clean close, or watchdog timeout), tracking liveness and the
    /// artifact list the guest reported. Pure of launch/teardown so a simulated guest can drive it over loopback.</summary>
    public static DynamicTelemetry ReadTelemetry(SandboxChannelListener listener)
    {
        var heartbeats = 0;
        IReadOnlyList<string> artifacts = [];

        while (true)
        {
            SandboxMessage? message;
            try
            {
                message = listener.Receive();
            }
            catch (TimeoutException)
            {
                Console.WriteLine("[dynamic] watchdog: no frame within the heartbeat window — treating the VM as dead.");
                return new DynamicTelemetry(CompletedCleanly: false, artifacts, heartbeats);
            }

            if (message is null)
                return new DynamicTelemetry(CompletedCleanly: false, artifacts, heartbeats);   // runtime closed early

            switch (message.Type)
            {
                case SandboxMessageType.Ready:
                    Console.WriteLine("[dynamic] runtime ready");
                    break;
                case SandboxMessageType.Heartbeat:
                    heartbeats++;
                    Console.WriteLine($"[dynamic] heartbeat #{heartbeats}: {message.Phase ?? "alive"} (t={message.ElapsedSeconds:F1}s)");
                    break;
                case SandboxMessageType.Error:
                    Console.WriteLine($"[dynamic] runtime error: {message.Detail}");
                    break;
                case SandboxMessageType.Done:
                    artifacts = message.Artifacts ?? [];
                    Console.WriteLine($"[dynamic] runtime done t={message.ElapsedSeconds:F1}s; artifacts: {(artifacts.Count == 0 ? "none" : string.Join(", ", artifacts))}");
                    return new DynamicTelemetry(CompletedCleanly: true, artifacts, heartbeats);
            }
        }
    }

    /// <summary>Fold the dynamic scores into a risk the same way the static stage accumulates soft evidence, and decide
    /// the verdict. Pure, so it is unit-tested directly without a sandbox.</summary>
    public static ScanResult Aggregate(Sample sample, double? behavior, double? memory, double denyThreshold = 0.8)
    {
        var verdicts = new List<DetectorVerdict>();
        if (behavior is double b) verdicts.Add(DetectorVerdict.Probabilistic("Behavior", b));
        if (memory is double m) verdicts.Add(DetectorVerdict.Probabilistic("Memory", m));

        var logOdds = RiskScore.Logit(RiskScore.BasePrior);
        foreach (var v in verdicts)
            logOdds += RiskScore.Evidence(v.Score);
        var score = RiskScore.Sigmoid(logOdds);

        var verdict = score >= denyThreshold ? Verdict.Deny : Verdict.Allow;
        return new ScanResult(sample, verdict, verdicts, score);
    }

    private double? AnalyzeBehavior(string? diagDir, string sampleStem)
    {
        if (behaviorAnalyzer is not { IsAvailable: true })
            return null;
        if (diagDir is null)
            return null;

        var scoped = Path.Combine(diagDir, SysmonScopeExporter.ScopedLogFileName(sampleStem));
        if (!File.Exists(scoped))
        {
            Console.WriteLine($"[dynamic] {sampleStem}: no scoped Sysmon log shipped back — behavior unscored.");
            return null;
        }
        Console.WriteLine($"[dynamic] {sampleStem}: analysing behavior...");
        return behaviorAnalyzer.Analyze(scoped);
    }

    private static void PrintRuntimeLog(SandboxSession session)
    {
        if (session.StagingDirectory is not { } staging)
            return;
        var log = Path.Combine(staging, "diag", SandboxPaths.RuntimeLog);
        if (!File.Exists(log))
            return;
        Console.WriteLine("---- runtime log ----");
        Console.WriteLine(File.ReadAllText(log).TrimEnd());
        Console.WriteLine("---------------------");
    }
}

/// <summary>What the host learned from the guest's heartbeat stream (liveness only — scores come from the artifacts).</summary>
public readonly record struct DynamicTelemetry(bool CompletedCleanly, IReadOnlyList<string> Artifacts, int Heartbeats);
