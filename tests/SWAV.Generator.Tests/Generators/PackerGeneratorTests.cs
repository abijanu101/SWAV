using System.Text;
using SWAV.Generator.Generators.Positive;

namespace SWAV.Generator.Tests.Generators;

public sealed class PackerGeneratorTests : IDisposable
{
    private static readonly byte[] Key = [1, 2, 3];

    private readonly string _out = Directory.CreateTempSubdirectory("swav-pout-").FullName;

    public void Dispose() => Directory.Delete(_out, recursive: true);

    [Fact]
    public void Pack_then_unpack_round_trips()
    {
        var payload = Encoding.ASCII.GetBytes("the quick brown fox packed and unpacked");
        var restored = PackerGenerator.Unpack(PackerGenerator.Pack(payload, Key), Key);
        Assert.Equal(payload, restored);
    }

    [Fact]
    public void Pack_removes_the_contiguous_payload_bytes()
    {
        var payload = Encoding.ASCII.GetBytes("SIGNATURE-MARKER-INSIDE");
        var packed = PackerGenerator.Pack(payload, Key);

        // The whole point: the recognisable bytes no longer sit contiguously on disk.
        Assert.DoesNotContain("SIGNATURE-MARKER-INSIDE", Encoding.ASCII.GetString(packed));
    }

    [Fact]
    public async Task Generates_requested_count_labelled_malicious()
    {
        var payloads = new byte[][] { Encoding.ASCII.GetBytes("payload-A"), Encoding.ASCII.GetBytes("payload-B") };

        var produced = await new PackerGenerator(Key, payloads).GenerateAsync(_out, count: 5);

        Assert.Equal(5, produced.Count);
        Assert.All(produced, s => Assert.True(s.IsMalicious));
        Assert.All(produced, s => Assert.EndsWith(".bin", s.Path));
    }

    [Fact]
    public async Task Each_generated_file_unpacks_to_a_payload()
    {
        var payload = Encoding.ASCII.GetBytes("round-trip-from-disk");
        var produced = await new PackerGenerator(Key, [payload]).GenerateAsync(_out, count: 1);

        var packed = await File.ReadAllBytesAsync(produced[0].Path);
        Assert.Equal(payload, PackerGenerator.Unpack(packed, Key));
    }

    [Fact]
    public async Task Zero_count_produces_nothing()
        => Assert.Empty(await new PackerGenerator(Key).GenerateAsync(_out, count: 0));
}
