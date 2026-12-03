using System.Text;
using SWAV.Generator;
using SWAV.Generator.Compilation;
using SWAV.Generator.Generators.Positive;

namespace SWAV.Generator.Tests.Generators;

// The self-extracting packer is the static-evasion showcase: it must (1) compile to a runnable PE labelled
// malicious and (2) leave none of the payload's tell-tale strings — nor any container magic — on disk, so the
// static detectors have nothing to match. These compile via csc, so counts are kept small.
public sealed class SelfExtractingPackerGeneratorTests : IDisposable
{
    private readonly CodeCompiler _compiler = new();
    private readonly string _out = Directory.CreateTempSubdirectory("swav-sx-").FullName;

    public void Dispose() => Directory.Delete(_out, recursive: true);

    [Fact]
    public async Task Produces_runnable_malicious_pes()
    {
        var generator = new SelfExtractingPackerGenerator(_compiler);
        Assert.Equal("SelfExtractingPacker", generator.Name);
        Assert.Equal(SampleCategory.Positive, generator.Category);

        var produced = await generator.GenerateAsync(_out, count: 2);

        Assert.Equal(2, produced.Count);
        foreach (var sample in produced)
        {
            Assert.True(sample.IsMalicious);
            var bytes = await File.ReadAllBytesAsync(sample.Path);
            Assert.Equal("MZ"u8.ToArray(), bytes[..2]);
        }
    }

    [Fact]
    public async Task Hides_payload_strings_and_leaves_no_container_magic()
    {
        // count: 3 exercises all three embedded behaviours (the generator rotates through SuspiciousBehaviors.All).
        var produced = await new SelfExtractingPackerGenerator(_compiler).GenerateAsync(_out, count: 3);

        // Plaintext markers that each payload's source contains, plus the byte-container magic — none may survive
        // into the packed artifact, since the payload is compressed + XOR'd + base64'd before being embedded.
        string[] forbidden = ["powershell", "listening on", "swav_churn", "TcpListener", "SWAVPK01"];

        foreach (var sample in produced)
        {
            var text = Encoding.ASCII.GetString(await File.ReadAllBytesAsync(sample.Path));
            foreach (var marker in forbidden)
                Assert.DoesNotContain(marker, text);
        }
    }
}
