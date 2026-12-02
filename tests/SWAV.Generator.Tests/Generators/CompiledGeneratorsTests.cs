using System.Text;
using SWAV.Generator;
using SWAV.Generator.Compilation;
using SWAV.Generator.Generators.Negative;
using SWAV.Generator.Generators.Positive;

namespace SWAV.Generator.Tests.Generators;

// Compiles one sample from each compiled generator, which is the real check that every embedded C# template is
// valid. These are slower (they invoke csc), so each generator produces a single sample.
public sealed class CompiledGeneratorsTests : IDisposable
{
    private readonly CodeCompiler _compiler = new();
    private readonly string _out = Directory.CreateTempSubdirectory("swav-cg-").FullName;

    public void Dispose() => Directory.Delete(_out, recursive: true);

    private static async Task AssertIsPe(string path)
    {
        Assert.True(File.Exists(path));
        var header = (await File.ReadAllBytesAsync(path))[..2];
        Assert.Equal("MZ"u8.ToArray(), header);
    }

    public static TheoryData<string, Func<CodeCompiler, ISampleGenerator>> NegativeGenerators => new()
    {
        { "SimpleBenign", c => new SimpleBenignGenerator(c) },
        { "PowerShellSpawner", c => new PowerShellSpawnerGenerator(c) },
        { "FileChurn", c => new FileChurnGenerator(c) },
        { "LoopbackBeacon", c => new LoopbackBeaconGenerator(c) },
    };

    [Theory]
    [MemberData(nameof(NegativeGenerators))]
    public async Task Negative_generator_compiles_a_benign_pe(string name, Func<CodeCompiler, ISampleGenerator> make)
    {
        var generator = make(_compiler);
        Assert.Equal(name, generator.Name);
        Assert.Equal(SampleCategory.Negative, generator.Category);

        var produced = await generator.GenerateAsync(_out, count: 1);

        var sample = Assert.Single(produced);
        Assert.False(sample.IsMalicious);
        await AssertIsPe(sample.Path);
    }

    [Fact]
    public async Task Eicar_carrier_appends_the_marker_and_labels_malicious()
    {
        // Harmless stand-in so the real EICAR string is never written to disk mid-test.
        var marker = Encoding.ASCII.GetBytes("<MARKER>");
        var generator = new EicarCarrierGenerator(_compiler, variants: [marker]);

        var produced = await generator.GenerateAsync(_out, count: 1);

        var sample = Assert.Single(produced);
        Assert.True(sample.IsMalicious);
        await AssertIsPe(sample.Path);

        // Marker sits as overlay data at the tail of the PE.
        var bytes = await File.ReadAllBytesAsync(sample.Path);
        Assert.Equal(marker, bytes[^marker.Length..]);
    }

    [Fact]
    public async Task Eicar_carrier_rotates_through_variants()
    {
        byte[][] variants = [Encoding.ASCII.GetBytes("AAA"), Encoding.ASCII.GetBytes("BBBB")];
        var produced = await new EicarCarrierGenerator(_compiler, variants: variants).GenerateAsync(_out, count: 2);

        var first = await File.ReadAllBytesAsync(produced[0].Path);
        var second = await File.ReadAllBytesAsync(produced[1].Path);
        Assert.Equal(variants[0], first[^3..]);
        Assert.Equal(variants[1], second[^4..]);
    }
}
