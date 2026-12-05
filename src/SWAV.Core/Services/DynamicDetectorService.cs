using SWAV.Core.Models;
using SWAV.Core.Network;
using SWAV.Core.Numerics;
using SWAV.Core.Services.Sandbox;

namespace SWAV.Core.Services;

/// <summary>
/// Host-side dynamic stage. Launches the sandbox, accepts the runtime's connection, then reads its heartbeat stream —
/// folding the Behavior/Memory scores into a running risk the same log-odds way the static stage does — and decides
/// the verdict. The host owns the verdict and the stopping: verdicts are never sent over the wire (see docs/wsb.md).
/// Synchronous; only the in-sandbox runtime is concurrent.
/// </summary>
public sealed class DynamicDetectorService(
    ISandboxInitService sandboxInit,
    int port = SandboxProtocol.DefaultPort,
    TimeSpan? acceptTimeout = null,
    double denyThreshold = 0.8) : IDynamicDetectorService
{
    private readonly TimeSpan _acceptTimeout = acceptTimeout ?? TimeSpan.FromSeconds(60);

    public ScanResult Scan(Sample sample, CancellationToken cancellationToken = default)
    {
        // Listen before launching, so a fast-booting runtime's connection is already queued when we accept.
        using var listener = new SandboxChannelListener(port);
        listener.Start();
        using var session = sandboxInit.Launch(sample, cancellationToken);

        if (!listener.AcceptOne(_acceptTimeout))
        {
            Console.WriteLine("[dynamic] runtime never connected within the accept window.");
            PrintRuntimeLog(session);
            return new ScanResult(sample, Verdict.Allow, [], RiskScore.BasePrior);   // inconclusive: static prior stands
        }

        var result = ReadAndAggregate(listener, sample, denyThreshold);
        PrintRuntimeLog(session);
        return result;
    }

    /// <summary>
    /// Read the runtime's message stream to its end (Done, clean close, or watchdog timeout), tracking the latest
    /// Behavior/Memory scores from heartbeats, then fold them into a risk score via log-odds and decide the verdict.
    /// Pure of launch/teardown so it can be driven by a simulated guest over loopback in tests.
    /// </summary>
    public static ScanResult ReadAndAggregate(SandboxChannelListener listener, Sample sample, double denyThreshold = 0.8)
    {
        double? behavior = null, memory = null;
        var heartbeats = 0;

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
                break;
            }

            if (message is null)
                break;   // runtime closed the connection

            switch (message.Type)
            {
                case SandboxMessageType.Ready:
                    Console.WriteLine("[dynamic] runtime ready");
                    break;
                case SandboxMessageType.Heartbeat:
                    heartbeats++;
                    behavior = message.BehaviorScore ?? behavior;
                    memory = message.MemoryScore ?? memory;
                    Console.WriteLine($"[dynamic] heartbeat #{heartbeats}: behavior={Show(behavior)} memory={Show(memory)} t={message.ElapsedSeconds:F1}s");
                    break;
                case SandboxMessageType.Error:
                    Console.WriteLine($"[dynamic] runtime error: {message.Detail}");
                    break;
                case SandboxMessageType.Done:
                    Console.WriteLine($"[dynamic] runtime done t={message.ElapsedSeconds:F1}s");
                    goto finished;
            }
        }
        finished:

        // Fold the latest dynamic scores into a risk the same way the static stage accumulates soft evidence.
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

    private static string Show(double? score) => score?.ToString("F2") ?? "—";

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
