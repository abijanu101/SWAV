using SWAV.Core.Models;
using SWAV.Core.Network;
using SWAV.Core.Services;

namespace SWAV.Core.Tests.Services;

// Drives DynamicDetectorService.ReadAndAggregate over a real loopback channel with a simulated guest, so the
// host-side read/aggregate/verdict logic is exercised without a sandbox. The guest runs on a background thread
// because both sides block (see SandboxChannelTests).
public sealed class DynamicDetectorServiceTests
{
    private static readonly Sample Sample = new("sample.bin");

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

    private static ScanResult Run(Action<ISandboxChannel> guestScript, double denyThreshold = 0.8)
    {
        using var host = new SandboxChannelListener(port: 0);
        host.Start();
        var guest = StartGuest(host.Port, guestScript);

        Assert.True(host.AcceptOne(TimeSpan.FromSeconds(5)));
        var result = DynamicDetectorService.ReadAndAggregate(host, Sample, denyThreshold);

        Assert.True(guest.Join(TimeSpan.FromSeconds(5)));
        return result;
    }

    [Fact]
    public void Rising_heartbeats_keep_the_latest_scores_and_deny_when_they_cross_the_threshold()
    {
        var result = Run(g =>
        {
            g.Send(SandboxMessage.Ready());
            g.Send(SandboxMessage.Heartbeat(0.2, 0.1, 3));
            g.Send(SandboxMessage.Heartbeat(0.5, 0.3, 6));
            g.Send(SandboxMessage.Heartbeat(0.8, 0.6, 9));
            g.Send(SandboxMessage.Done(9));
        });

        Assert.Equal(Verdict.Deny, result.Verdict);                 // 0.8 + 0.6 folded in log-odds clears 0.8
        Assert.Equal(2, result.DetectorVerdicts.Count);
        Assert.Equal(0.8, result.DetectorVerdicts.Single(v => v.Detector == "Behavior").Score);
        Assert.Equal(0.6, result.DetectorVerdicts.Single(v => v.Detector == "Memory").Score);
    }

    [Fact]
    public void Low_scores_stay_below_the_threshold_and_allow()
    {
        var result = Run(g =>
        {
            g.Send(SandboxMessage.Ready());
            g.Send(SandboxMessage.Heartbeat(0.1, 0.1, 3));
            g.Send(SandboxMessage.Done(3));
        });

        Assert.Equal(Verdict.Allow, result.Verdict);
        Assert.True(result.Score < 0.8);
    }

    [Fact]
    public void A_heartbeat_with_no_scores_carries_the_previous_ones_forward()
    {
        var result = Run(g =>
        {
            g.Send(SandboxMessage.Ready());
            g.Send(SandboxMessage.Heartbeat(0.9, 0.9, 3));
            g.Send(SandboxMessage.Heartbeat(null, null, 6));   // detector hasn't re-measured yet
            g.Send(SandboxMessage.Done(6));
        });

        Assert.Equal(0.9, result.DetectorVerdicts.Single(v => v.Detector == "Behavior").Score);
        Assert.Equal(0.9, result.DetectorVerdicts.Single(v => v.Detector == "Memory").Score);
    }

    [Fact]
    public void No_heartbeats_means_no_dynamic_evidence_and_the_base_prior_stands()
    {
        var result = Run(g =>
        {
            g.Send(SandboxMessage.Ready());
            g.Send(SandboxMessage.Done(1));
        });

        Assert.Empty(result.DetectorVerdicts);
        Assert.Equal(Verdict.Allow, result.Verdict);
    }
}
