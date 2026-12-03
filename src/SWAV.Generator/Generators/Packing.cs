using System.IO.Compression;

namespace SWAV.Generator.Generators;

// The pack transform shared by the self-extracting packer (positive, which unpacks and runs its payload) and the
// inert packer (negative, which unpacks to memory and discards it). Keeping one definition guarantees the two
// produce the *same kind* of container — a `Deflate`+XOR, base64-encoded blob with no magic header — so on disk
// they are static twins and the only thing that differs is runtime behaviour.
public static class Packing
{
    public static readonly byte[] DefaultKey = [0x5A, 0xA5, 0x3C, 0xC3, 0x17, 0x71];

    // payload -> base64( XOR( Deflate(payload), key ) ). No framing or magic, so nothing for a signature to latch.
    public static string ToBlob(byte[] payload, byte[] key)
        => Convert.ToBase64String(Xor(Compress(payload), key));

    private static byte[] Compress(byte[] data)
    {
        using var output = new MemoryStream();
        using (var deflate = new DeflateStream(output, CompressionLevel.Optimal, leaveOpen: true))
            deflate.Write(data, 0, data.Length);
        return output.ToArray();
    }

    private static byte[] Xor(byte[] data, byte[] key)
    {
        var result = (byte[])data.Clone();
        for (var i = 0; i < result.Length; i++)
            result[i] ^= key[i % key.Length];
        return result;
    }

    // The decode/inflate preamble both stubs embed, parameterised by the blob and key literals. A stub appends its
    // own tail: the positive drops+spawns `output`, the negative reads its length and discards it.
    public static string StubPreamble(string blobBase64, byte[] key)
        => $$"""
            using System;
            using System.Diagnostics;
            using System.IO;
            using System.IO.Compression;

            var packed = Convert.FromBase64String("{{blobBase64}}");
            byte[] key = { {{string.Join(", ", key)}} };
            for (int i = 0; i < packed.Length; i++) packed[i] ^= key[i % key.Length];

            using var input = new MemoryStream(packed);
            using var deflate = new DeflateStream(input, CompressionMode.Decompress);
            using var output = new MemoryStream();
            deflate.CopyTo(output);
            """;
}
