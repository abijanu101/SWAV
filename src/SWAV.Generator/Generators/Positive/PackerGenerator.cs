using System.Buffers.Binary;
using System.IO.Compression;
using SWAV.Core.Models;

namespace SWAV.Generator.Generators.Positive;

// Positive: a packer that compresses then obfuscates a payload into a high-entropy container whose on-disk bytes
// no longer match a static signature or an exact hash — the static-evasion test (does signature matching fail
// where fuzzy hashing / the ML classifier still fire?). It generates its own payload (an EICAR variant) rather
// than wrapping another sample, so it is standalone. The payload stays inert; packing just makes it harder to
// spot by content.
//
// Container layout: 8-byte magic | 4-byte LE original length | XOR(Deflate(payload), key). The format is
// self-describing and the transform is lossless — Unpack round-trips it, which the tests assert.
public sealed class PackerGenerator : ISampleGenerator
{
    private static readonly byte[] Magic = "SWAVPK01"u8.ToArray();

    private readonly byte[] _key;
    private readonly IReadOnlyList<byte[]> _payloads;

    public PackerGenerator(byte[]? key = null, IReadOnlyList<byte[]>? payloads = null)
    {
        _key = key is { Length: > 0 } ? key : [0x5A, 0xA5, 0x3C, 0xC3, 0x17, 0x71];
        _payloads = payloads is { Count: > 0 } ? payloads : EicarVariants.All();
    }

    public string Name => "Packer";
    public SampleCategory Category => SampleCategory.Positive;

    public async Task<IReadOnlyList<Sample>> GenerateAsync(
        string outputDirectory,
        int count,
        CancellationToken cancellationToken = default)
    {
        Directory.CreateDirectory(outputDirectory);

        var samples = new List<Sample>(count);
        for (var i = 0; i < count; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();

            var payload = _payloads[i % _payloads.Count];
            var destination = Path.Combine(outputDirectory, $"packed_{i + 1:D2}.bin");
            await File.WriteAllBytesAsync(destination, Pack(payload, _key), cancellationToken);

            samples.Add(new Sample(destination, IsMalicious: true));
        }

        return samples;
    }

    public static byte[] Pack(byte[] payload, byte[] key)
    {
        using var compressed = new MemoryStream();
        using (var deflate = new DeflateStream(compressed, CompressionLevel.Optimal, leaveOpen: true))
            deflate.Write(payload, 0, payload.Length);

        var body = compressed.ToArray();
        Obfuscate(body, key);

        var packed = new byte[Magic.Length + sizeof(uint) + body.Length];
        Magic.CopyTo(packed, 0);
        BinaryPrimitives.WriteUInt32LittleEndian(packed.AsSpan(Magic.Length), (uint)payload.Length);
        body.CopyTo(packed, Magic.Length + sizeof(uint));
        return packed;
    }

    // Inverse of Pack; present so tests can prove the transform is lossless (and a future unpacker has a reference).
    public static byte[] Unpack(byte[] packed, byte[] key)
    {
        if (packed.Length < Magic.Length + sizeof(uint) || !packed.AsSpan(0, Magic.Length).SequenceEqual(Magic))
            throw new ArgumentException("Not a SWAV packed container.", nameof(packed));

        var originalLength = BinaryPrimitives.ReadUInt32LittleEndian(packed.AsSpan(Magic.Length));
        var body = packed[(Magic.Length + sizeof(uint))..];
        Obfuscate(body, key);

        using var source = new MemoryStream(body);
        using var deflate = new DeflateStream(source, CompressionMode.Decompress);
        var output = new byte[originalLength];
        deflate.ReadExactly(output);
        return output;
    }

    // XOR is its own inverse, so the same routine packs and unpacks.
    private static void Obfuscate(byte[] data, byte[] key)
    {
        for (var i = 0; i < data.Length; i++)
            data[i] ^= key[i % key.Length];
    }
}
