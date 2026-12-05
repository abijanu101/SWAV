using System.Net.Sockets;
using SWAV.Core.Network;

namespace SWAV.Core.Tests.Network;

// Loopback tests of the guest channel (TcpSandboxChannel, sync) talking to the host receiver
// (SandboxChannelListener, sync). The guest runs on a background thread because both sides block.
public sealed class SandboxChannelTests
{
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

    [Fact]
    public void Guest_connects_and_host_receives_the_message_sequence()
    {
        using var host = new SandboxChannelListener(port: 0);
        host.Start();

        var guest = StartGuest(host.Port, g =>
        {
            g.Send(SandboxMessage.Ready());
            g.Send(SandboxMessage.Heartbeat(3, "running sample"));
            g.Send(SandboxMessage.Done(9, ["sysmon-scoped.evtx"]));
        });

        Assert.True(host.AcceptOne(TimeSpan.FromSeconds(5)));
        Assert.Equal(SandboxMessageType.Ready, host.Receive()!.Type);

        var beat = host.Receive();
        Assert.Equal(SandboxMessageType.Heartbeat, beat!.Type);
        Assert.Equal("running sample", beat.Phase);

        var done = host.Receive();
        Assert.Equal(SandboxMessageType.Done, done!.Type);
        Assert.Equal(["sysmon-scoped.evtx"], done.Artifacts);

        Assert.True(guest.Join(TimeSpan.FromSeconds(5)));
    }

    [Fact]
    public void Receive_returns_null_when_the_guest_closes_cleanly()
    {
        using var host = new SandboxChannelListener(port: 0);
        host.Start();

        var guest = StartGuest(host.Port, g => g.Send(SandboxMessage.Ready()));

        Assert.True(host.AcceptOne(TimeSpan.FromSeconds(5)));
        Assert.Equal(SandboxMessageType.Ready, host.Receive()!.Type);
        Assert.Null(host.Receive());   // guest sent one message then disposed -> clean close

        Assert.True(guest.Join(TimeSpan.FromSeconds(5)));
    }

    [Fact]
    public void Watchdog_times_out_when_the_guest_goes_silent()
    {
        using var host = new SandboxChannelListener(port: 0, receiveTimeout: TimeSpan.FromMilliseconds(300));
        host.Start();

        // Connect but never send — simulates a hung/booted-but-dead runtime.
        using var silent = new TcpClient();
        silent.Connect("127.0.0.1", host.Port);

        Assert.True(host.AcceptOne(TimeSpan.FromSeconds(5)));
        Assert.Throws<TimeoutException>(() => host.Receive());
    }

    [Fact]
    public void AcceptOne_returns_false_when_nobody_connects()
    {
        using var host = new SandboxChannelListener(port: 0);
        host.Start();
        Assert.False(host.AcceptOne(TimeSpan.FromMilliseconds(300)));
    }
}
