using System.Text;
using SWAV.Generator;
using SWAV.Generator.Compilation;
using SWAV.Generator.Generators.Negative;

namespace SWAV.Generator.Tests.Generators;

// The inert packer is the hard-negative twin of the self-extracting packer: it must pack a real malicious payload
// with the same container (so it is a static twin) yet be labelled benign and never execute it. These compile via
// csc, so counts are kept small.
public sealed class InertPackerGeneratorTests : IDisposable
{
    private readonly CodeCompiler _compiler = new();
    private readonly string _out = Directory.CreateTempSubdirectory("swav-inert-").FullName;

    public void Dispose() => Directory.Delete(_out, recursive: true);

    [Fact]
    public async Task Produces_benign_pes()
    {
        var generator = new InertPackerGenerator(_compiler);
        Assert.Equal("InertPacker", generator.Name);
        Assert.Equal(SampleCategory.Negative, generator.Category);

        var produced = await generator.GenerateAsync(_out, count: 2);

        Assert.Equal(2, produced.Count);
        foreach (var sample in produced)
        {
            Assert.False(sample.IsMalicious);
            var bytes = await File.ReadAllBytesAsync(sample.Path);
            Assert.Equal("MZ"u8.ToArray(), bytes[..2]);
        }
    }

    [Fact]
    public async Task Hides_the_packed_payload_just_like_the_positive_packer()
    {
        // count: 3 exercises all three embedded behaviours. Although the packed payload is genuinely malicious, none
        // of its strings (nor any container magic) may appear on disk — that is what makes this a static twin of the
        // self-extracting packer.
        var produced = await new InertPackerGenerator(_compiler).GenerateAsync(_out, count: 3);

        string[] forbidden = ["powershell", "listening on", "swav_churn", "TcpListener", "SWAVPK01"];

        foreach (var sample in produced)
        {
            var text = Encoding.ASCII.GetString(await File.ReadAllBytesAsync(sample.Path));
            foreach (var marker in forbidden)
                Assert.DoesNotContain(marker, text);
        }
    }
}
