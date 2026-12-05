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
    public void Round_trips_a_heartbeat_with_scores()
    {
        var result = RoundTrip(SandboxMessage.Heartbeat(behaviorScore: 0.7, memoryScore: 0.3, elapsedSeconds: 42.5));

        Assert.Equal(SandboxMessageType.Heartbeat, result!.Type);
        Assert.Equal(0.7, result.BehaviorScore);
        Assert.Equal(0.3, result.MemoryScore);
        Assert.Equal(42.5, result.ElapsedSeconds);
        Assert.Null(result.Detail);
    }

    [Fact]
    public void Heartbeat_preserves_null_scores_as_not_yet_measured()
    {
        // null (no measurement yet) must survive the wire distinct from 0.0.
        var result = RoundTrip(SandboxMessage.Heartbeat(behaviorScore: null, memoryScore: 0.5, elapsedSeconds: 3));

        Assert.Null(result!.BehaviorScore);
        Assert.Equal(0.5, result.MemoryScore);
    }

    [Fact]
    public void Round_trips_an_error_message()
    {
        var result = RoundTrip(SandboxMessage.Error("winpmem driver failed to load"));

        Assert.Equal(SandboxMessageType.Error, result!.Type);
        Assert.Equal("winpmem driver failed to load", result.Detail);
    }

    [Fact]
    public void Round_trips_a_done_message()
    {
        var result = RoundTrip(SandboxMessage.Done(elapsedSeconds: 90));

        Assert.Equal(SandboxMessageType.Done, result!.Type);
        Assert.Equal(90, result.ElapsedSeconds);
    }

    [Fact]
    public void Reads_multiple_messages_in_sequence_from_one_stream()
    {
        using var stream = new MemoryStream();
        MessageFramer.Write(stream, SandboxMessage.Ready());
        MessageFramer.Write(stream, SandboxMessage.Heartbeat(0.1, 0.2, 1));
        MessageFramer.Write(stream, SandboxMessage.Done(2));
        stream.Position = 0;

        Assert.Equal(SandboxMessageType.Ready, MessageFramer.Read(stream)!.Type);
        var beat = MessageFramer.Read(stream);
        Assert.Equal(0.1, beat!.BehaviorScore);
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
        MessageFramer.Write(full, SandboxMessage.Heartbeat(0.9, 0.9, 10));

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
