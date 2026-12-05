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
    MemoryAnalyzer? memoryAnalyzer = null,
    int port = SandboxProtocol.DefaultPort,
    TimeSpan? acceptTimeout = null,
    double denyThreshold = 0.8) : IDynamicDetectorService
{
    private readonly TimeSpan _acceptTimeout = acceptTimeout ?? TimeSpan.FromSeconds(60);

    public ScanResult Scan(Sample sample, double prior = RiskScore.BasePrior, CancellationToken cancellationToken = default)
        => ScanBatch([sample], [prior], cancellationToken)[0];

    /// <summary>
    /// Run many samples in a single sandbox boot — amortising the ~minute of boot + Sysmon install across the whole
    /// batch. The runtime runs each staged sample in turn and ships one scoped Sysmon log per sample; the host analyses
    /// each on its own hardware. Each sample starts from its own <paramref name="priors"/> entry — the static stage's
    /// posterior for that sample — so the dynamic signals nudge the static verdict rather than a flat base rate. Results
    /// are returned in the same order as <paramref name="samples"/>.
    /// </summary>
    public IReadOnlyList<ScanResult> ScanBatch(
        IReadOnlyList<Sample> samples, IReadOnlyList<double> priors, CancellationToken cancellationToken = default)
    {
        if (samples.Count != priors.Count)
            throw new ArgumentException("A prior is required for every sample.", nameof(priors));
        if (samples.Count == 0) return [];

        // Listen before launching, so a fast-booting runtime's connection is already queued when we accept.
        using var listener = new SandboxChannelListener(port);
        listener.Start();
        using var session = sandboxInit.Launch([.. samples.Select(s => s.Path)], cancellationToken);

        if (!listener.AcceptOne(_acceptTimeout))
        {
            Console.WriteLine("[dynamic] runtime never connected within the accept window.");
            PrintRuntimeLog(session);
            // Inconclusive for every sample: the static prior stands (no dynamic evidence to fold in).
            return [.. samples.Select((s, i) => new ScanResult(s, Verdict.Allow, [], priors[i]))];
        }

        var telemetry = ReadTelemetry(listener);
        PrintRuntimeLog(session);

        if (!telemetry.CompletedCleanly)
            Console.WriteLine("[dynamic] run did not complete cleanly — analysing whatever artifacts arrived.");

        // Host-side analysis of the artifacts the guest shipped to the mapped diag folder. The RAM image is captured
        // once per boot (full memory can't be scoped per process), so it is analysed once and its score is shared
        // across the batch; behavior is scoped per sample.
        var diag = session.StagingDirectory is { } staging ? Path.Combine(staging, "diag") : null;
        var memory = AnalyzeMemory(diag);
        return [.. samples.Select((sample, i) =>
        {
            var stem = Path.GetFileNameWithoutExtension(sample.Path);
            var behavior = AnalyzeBehavior(diag, stem);
            return Aggregate(sample, priors[i], behavior, memory, denyThreshold);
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

    /// <summary>Fold the dynamic scores onto the static stage's posterior (<paramref name="prior"/>) the same log-odds
    /// way the static stage accumulates soft evidence, and decide the verdict. Starting from the static prior rather than
    /// a flat base rate is the static→dynamic handoff: EMBER's probability is the starting point the weaker behaviour and
    /// memory signals then nudge. Pure, so it is unit-tested directly without a sandbox.</summary>
    public static ScanResult Aggregate(Sample sample, double prior, double? behavior, double? memory, double denyThreshold = 0.8)
    {
        var verdicts = new List<DetectorVerdict>();
        if (behavior is double b) verdicts.Add(DetectorVerdict.Probabilistic("Behavior", b));
        if (memory is double m) verdicts.Add(DetectorVerdict.Probabilistic("Memory", m));

        var logOdds = RiskScore.Logit(prior);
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

    private double? AnalyzeMemory(string? diagDir)
    {
        if (memoryAnalyzer is not { IsAvailable: true })
            return null;
        if (diagDir is null)
            return null;

        var dump = Path.Combine(diagDir, MemoryDumper.DumpFileName);
        if (!File.Exists(dump))
        {
            Console.WriteLine("[dynamic] no RAM image shipped back — memory unscored.");
            return null;
        }

        // Diagnostic escape hatch: SWAV_KEEP_DUMP=<path> preserves the (otherwise-transient) RAM image so the memory
        // analyzer can be iterated offline instead of over slow sandbox runs. Off by default (a 10GB copy).
        if (Environment.GetEnvironmentVariable("SWAV_KEEP_DUMP") is { Length: > 0 } keep)
        {
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(keep)!);
                Console.WriteLine($"[dynamic] preserving RAM image -> {keep} (SWAV_KEEP_DUMP set; this copies ~10GB)...");
                File.Copy(dump, keep, overwrite: true);
            }
            catch (Exception ex) { Console.WriteLine($"[dynamic] could not preserve RAM image ({ex.GetType().Name}: {ex.Message})"); }
        }

        Console.WriteLine("[dynamic] analysing memory (Volatility malfind — this takes a few minutes)...");
        return memoryAnalyzer.Analyze(dump);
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
