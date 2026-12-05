using SWAV.Core.Models;
using SWAV.Core.Network;
using SWAV.Core.Numerics;
using SWAV.Core.Services;

namespace SWAV.Core.Tests.Services;

public sealed class DynamicDetectorServiceTests
{
    private static readonly Sample Sample = new("sample.bin");

    // ---- Aggregate: pure log-odds folding of the host-computed scores ----------------------------------------

    [Fact]
    public void Aggregate_denies_when_folded_scores_cross_the_threshold()
    {
        var result = DynamicDetectorService.Aggregate(Sample, RiskScore.BasePrior, behavior: 0.8, memory: 0.6, denyThreshold: 0.8);

        Assert.Equal(Verdict.Deny, result.Verdict);
        Assert.Equal(0.8, result.DetectorVerdicts.Single(v => v.Detector == "Behavior").Score);
        Assert.Equal(0.6, result.DetectorVerdicts.Single(v => v.Detector == "Memory").Score);
    }

    [Fact]
    public void Aggregate_allows_when_scores_stay_low()
    {
        var result = DynamicDetectorService.Aggregate(Sample, RiskScore.BasePrior, behavior: 0.1, memory: 0.1, denyThreshold: 0.8);

        Assert.Equal(Verdict.Allow, result.Verdict);
        Assert.True(result.Score < 0.8);
    }

    [Fact]
    public void Aggregate_uses_only_the_scores_that_are_present()
    {
        var behaviorOnly = DynamicDetectorService.Aggregate(Sample, RiskScore.BasePrior, behavior: 0.9, memory: null, denyThreshold: 0.8);
        Assert.Single(behaviorOnly.DetectorVerdicts);
        Assert.Equal("Behavior", behaviorOnly.DetectorVerdicts[0].Detector);

        var memoryOnly = DynamicDetectorService.Aggregate(Sample, RiskScore.BasePrior, behavior: null, memory: 0.2, denyThreshold: 0.8);
        Assert.Single(memoryOnly.DetectorVerdicts);
        Assert.Equal("Memory", memoryOnly.DetectorVerdicts[0].Detector);
    }

    [Fact]
    public void Aggregate_with_no_scores_leaves_the_prior_untouched()
    {
        // No dynamic evidence ⇒ the score is exactly the static prior it started from (the handoff is lossless).
        var result = DynamicDetectorService.Aggregate(Sample, prior: 0.42, behavior: null, memory: null, denyThreshold: 0.8);

        Assert.Empty(result.DetectorVerdicts);
        Assert.Equal(0.42, result.Score, precision: 6);
        Assert.Equal(Verdict.Allow, result.Verdict);
    }

    [Fact]
    public void Aggregate_starts_from_the_static_prior_so_a_high_prior_can_tip_the_verdict()
    {
        // The same weak behaviour signal that stays Allow from the base prior crosses the threshold when the static
        // stage already handed over a high posterior — the static→dynamic handoff doing its job.
        var fromBase = DynamicDetectorService.Aggregate(Sample, prior: RiskScore.BasePrior, behavior: 0.6, memory: null, denyThreshold: 0.8);
        Assert.Equal(Verdict.Allow, fromBase.Verdict);

        var fromHighPrior = DynamicDetectorService.Aggregate(Sample, prior: 0.85, behavior: 0.6, memory: null, denyThreshold: 0.8);
        Assert.Equal(Verdict.Deny, fromHighPrior.Verdict);
        Assert.True(fromHighPrior.Score > fromBase.Score);
    }

    // ---- ReadTelemetry: liveness + artifact list from the guest's stream (driven over loopback) --------------

    private static Thread StartGuest(int port, Action<ISandboxChannel> script)
    {
        var thread = new Thread(() =>
        {
            using var guest = new TcpSandboxChannel("127.0.0.1", port);
            guest.Connect();
            script(guest);
        }) { IsBackground = true };
        thread.Start();
        return thread;
    }

    private static DynamicTelemetry ReadFrom(Action<ISandboxChannel> guestScript)
    {
        using var host = new SandboxChannelListener(port: 0);
        host.Start();
        var guest = StartGuest(host.Port, guestScript);

        Assert.True(host.AcceptOne(TimeSpan.FromSeconds(5)));
        var telemetry = DynamicDetectorService.ReadTelemetry(host);

        Assert.True(guest.Join(TimeSpan.FromSeconds(5)));
        return telemetry;
    }

    [Fact]
    public void ReadTelemetry_reports_clean_completion_with_the_artifact_list()
    {
        var telemetry = ReadFrom(g =>
        {
            g.Send(SandboxMessage.Ready());
            g.Send(SandboxMessage.Heartbeat(3, "running sample"));
            g.Send(SandboxMessage.Heartbeat(6, "capturing behavior log"));
            g.Send(SandboxMessage.Done(9, ["sysmon-scoped.evtx"]));
        });

        Assert.True(telemetry.CompletedCleanly);
        Assert.Equal(2, telemetry.Heartbeats);
        Assert.Equal(["sysmon-scoped.evtx"], telemetry.Artifacts);
    }

    [Fact]
    public void ReadTelemetry_flags_an_unclean_close_with_no_done()
    {
        var telemetry = ReadFrom(g =>
        {
            g.Send(SandboxMessage.Ready());
            g.Send(SandboxMessage.Heartbeat(3, "running sample"));
            // guest disconnects without a Done
        });

        Assert.False(telemetry.CompletedCleanly);
        Assert.Empty(telemetry.Artifacts);
    }
}
