using System.Buffers.Binary;
using SWAV.Core.Network;

namespace SWAV.Core.Tests.Network;

public sealed class MessageFramerTests
{
    private static SandboxMessage? RoundTrip(SandboxMessage message)
    {
        using var stream = new MemoryStream();
        MessageFramer.Write(stream, message);
        stream.Position = 0;
        return MessageFramer.Read(stream);
    }

    [Fact]
    public void Round_trips_a_ready_message()
    {
        var result = RoundTrip(SandboxMessage.Ready());
        Assert.Equal(SandboxMessageType.Ready, result!.Type);
    }

    [Fact]
    public void Round_trips_a_heartbeat_with_a_phase()
    {
        var result = RoundTrip(SandboxMessage.Heartbeat(elapsedSeconds: 42.5, phase: "capturing behavior log"));

        Assert.Equal(SandboxMessageType.Heartbeat, result!.Type);
        Assert.Equal(42.5, result.ElapsedSeconds);
        Assert.Equal("capturing behavior log", result.Phase);
        Assert.Null(result.Detail);
    }

    [Fact]
    public void Heartbeat_phase_is_optional()
    {
        var result = RoundTrip(SandboxMessage.Heartbeat(elapsedSeconds: 3));

        Assert.Equal(SandboxMessageType.Heartbeat, result!.Type);
        Assert.Null(result.Phase);
    }

    [Fact]
    public void Round_trips_an_error_message()
    {
        var result = RoundTrip(SandboxMessage.Error("winpmem driver failed to load"));

        Assert.Equal(SandboxMessageType.Error, result!.Type);
        Assert.Equal("winpmem driver failed to load", result.Detail);
    }

    [Fact]
    public void Round_trips_a_done_message_with_its_artifact_list()
    {
        var result = RoundTrip(SandboxMessage.Done(elapsedSeconds: 90, artifacts: ["sysmon-scoped.evtx", "memory.dmp"]));

        Assert.Equal(SandboxMessageType.Done, result!.Type);
        Assert.Equal(90, result.ElapsedSeconds);
        Assert.Equal(["sysmon-scoped.evtx", "memory.dmp"], result.Artifacts);
    }

    [Fact]
    public void Reads_multiple_messages_in_sequence_from_one_stream()
    {
        using var stream = new MemoryStream();
        MessageFramer.Write(stream, SandboxMessage.Ready());
        MessageFramer.Write(stream, SandboxMessage.Heartbeat(1, "running sample"));
        MessageFramer.Write(stream, SandboxMessage.Done(2));
        stream.Position = 0;

        Assert.Equal(SandboxMessageType.Ready, MessageFramer.Read(stream)!.Type);
        var beat = MessageFramer.Read(stream);
        Assert.Equal("running sample", beat!.Phase);
        Assert.Equal(SandboxMessageType.Done, MessageFramer.Read(stream)!.Type);
    }

    [Fact]
    public void Clean_eof_at_a_frame_boundary_returns_null()
    {
        using var stream = new MemoryStream();   // empty = peer closed with nothing pending
        Assert.Null(MessageFramer.Read(stream));
    }

    [Fact]
    public void Null_is_returned_only_between_frames_not_mid_stream()
    {
        using var stream = new MemoryStream();
        MessageFramer.Write(stream, SandboxMessage.Ready());
        stream.Position = 0;

        Assert.NotNull(MessageFramer.Read(stream));   // the one frame
        Assert.Null(MessageFramer.Read(stream));      // then clean EOF
    }

    [Fact]
    public void Truncated_frame_throws()
    {
        using var full = new MemoryStream();
        MessageFramer.Write(full, SandboxMessage.Heartbeat(10, "running sample"));

        // Keep the length prefix but drop the back half of the payload.
        var bytes = full.ToArray();
        using var truncated = new MemoryStream(bytes[..(bytes.Length - 5)]);

        Assert.Throws<EndOfStreamException>(() => MessageFramer.Read(truncated));
    }

    [Fact]
    public void Oversized_length_prefix_is_rejected()
    {
        var prefix = new byte[sizeof(int)];
        BinaryPrimitives.WriteInt32LittleEndian(prefix, SandboxProtocol.MaxMessageBytes + 1);
        using var stream = new MemoryStream(prefix);

        Assert.Throws<InvalidDataException>(() => MessageFramer.Read(stream));
    }

    [Fact]
    public void Negative_length_prefix_is_rejected()
    {
        var prefix = new byte[sizeof(int)];
        BinaryPrimitives.WriteInt32LittleEndian(prefix, -1);
        using var stream = new MemoryStream(prefix);

        Assert.Throws<InvalidDataException>(() => MessageFramer.Read(stream));
    }
}
