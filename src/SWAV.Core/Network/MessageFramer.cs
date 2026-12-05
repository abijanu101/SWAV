using System.Buffers.Binary;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace SWAV.Core.Network;

/// <summary>
/// Length-prefixed framing for <see cref="SandboxMessage"/> over a byte stream: each frame is a 4-byte little-endian
/// length followed by that many bytes of UTF-8 JSON. Length prefixing is what lets the reader recover exact message
/// boundaries from a TCP stream (which has none of its own). Synchronous: the wire I/O blocks — only SWAV.Runtime's
/// own orchestration is async, and it calls these from its single sender loop.
/// </summary>
public static class MessageFramer
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    /// <summary>Serialize <paramref name="message"/> and write one framed message to the stream.</summary>
    public static void Write(Stream stream, SandboxMessage message)
    {
        var payload = JsonSerializer.SerializeToUtf8Bytes(message, JsonOptions);
        if (payload.Length > SandboxProtocol.MaxMessageBytes)
            throw new InvalidOperationException($"Message is {payload.Length} bytes, over the {SandboxProtocol.MaxMessageBytes}-byte cap.");

        var prefix = new byte[sizeof(int)];
        BinaryPrimitives.WriteInt32LittleEndian(prefix, payload.Length);

        stream.Write(prefix, 0, prefix.Length);
        stream.Write(payload, 0, payload.Length);
        stream.Flush();
    }

    /// <summary>
    /// Read one framed message, or <c>null</c> if the peer closed the connection cleanly at a frame boundary.
    /// Throws <see cref="EndOfStreamException"/> on a truncated frame and <see cref="InvalidDataException"/> on a
    /// length prefix that is negative or over the cap. A read timeout set on the stream surfaces as its own
    /// exception (e.g. <see cref="IOException"/>) — the host uses that as its heartbeat watchdog.
    /// </summary>
    public static SandboxMessage? Read(Stream stream)
    {
        var prefix = new byte[sizeof(int)];
        if (!ReadFull(stream, prefix))
            return null;   // clean EOF at a frame boundary

        var length = BinaryPrimitives.ReadInt32LittleEndian(prefix);
        if (length < 0 || length > SandboxProtocol.MaxMessageBytes)
            throw new InvalidDataException($"Frame length {length} is out of range (0..{SandboxProtocol.MaxMessageBytes}).");

        var payload = new byte[length];
        if (length > 0 && !ReadFull(stream, payload))
            throw new EndOfStreamException("Connection closed mid-frame.");

        return JsonSerializer.Deserialize<SandboxMessage>(payload, JsonOptions)
            ?? throw new InvalidDataException("Frame payload deserialized to null.");
    }

    // Fills buffer completely. Returns false only on a clean EOF before any byte of this frame was read; throws on a
    // partial read (a frame cut short mid-way).
    private static bool ReadFull(Stream stream, byte[] buffer)
    {
        var offset = 0;
        while (offset < buffer.Length)
        {
            var read = stream.Read(buffer, offset, buffer.Length - offset);
            if (read == 0)
            {
                if (offset == 0)
                    return false;   // nothing of this frame arrived — peer closed between frames
                throw new EndOfStreamException("Connection closed mid-frame.");
            }
            offset += read;
        }
        return true;
    }
}
