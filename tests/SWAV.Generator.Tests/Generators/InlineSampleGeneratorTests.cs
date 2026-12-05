using SWAV.Generator;
using SWAV.Generator.Compilation;
using SWAV.Generator.Generators;

namespace SWAV.Generator.Tests.Generators;

// An inline sample must compile and wire exactly like a generator-produced one: a real PE, its .cs retained beside it
// (the dynamic stage republishes that), and category/stem derived from the name + label. These invoke csc, so each
// case compiles a single tiny program.
public sealed class InlineSampleGeneratorTests : IDisposable
{
    private readonly CodeCompiler _compiler = new();
    private readonly string _out = Directory.CreateTempSubdirectory("swav-inline-").FullName;

    public void Dispose() => Directory.Delete(_out, recursive: true);

    private const string TrivialSource =
        """
        using System;
        Console.WriteLine("inline sample ok");
        """;

    [Fact]
    public async Task Benign_inline_sample_compiles_to_a_pe_with_its_source_retained()
    {
        var generator = new InlineSampleGenerator(_compiler, name: "Probe", malicious: false, source: TrivialSource);

        Assert.Equal("Probe", generator.Name);
        Assert.Equal(SampleCategory.Negative, generator.Category);   // benign ⇒ negative half of the corpus

        var sample = Assert.Single(await generator.GenerateAsync(_out, count: 1));

        Assert.False(sample.IsMalicious);
        Assert.True(File.Exists(sample.Path));
        Assert.Equal("MZ"u8.ToArray(), (await File.ReadAllBytesAsync(sample.Path))[..2]);

        // The dynamic stage finds the source by changing the exe's extension to .cs — it must sit right beside it.
        var retained = Path.ChangeExtension(sample.Path, ".cs");
        Assert.True(File.Exists(retained));
        Assert.Equal(TrivialSource, await File.ReadAllTextAsync(retained));

        // Stem is derived from the name (lower-cased), so the file is …/probe_01.exe.
        Assert.Equal("probe_01.exe", Path.GetFileName(sample.Path));
    }

    [Fact]
    public async Task Malicious_inline_sample_is_a_positive()
    {
        var generator = new InlineSampleGenerator(_compiler, name: "Ransomware", malicious: true, source: TrivialSource);

        Assert.Equal(SampleCategory.Positive, generator.Category);

        var sample = Assert.Single(await generator.GenerateAsync(_out, count: 1));
        Assert.True(sample.IsMalicious);
    }

    [Fact]
    public async Task Emits_exactly_its_own_count_ignoring_the_requested_split_share()
    {
        // GeneratorService hands each generator a share of the category budget; an inline sample is one specific
        // program, so it must ignore that and emit exactly its own count (default 1) however large the share.
        var generator = new InlineSampleGenerator(_compiler, name: "Probe", malicious: false, source: TrivialSource);

        var produced = await generator.GenerateAsync(_out, count: 9);

        Assert.Single(produced);
    }

    [Fact]
    public async Task Name_with_spaces_and_punctuation_becomes_a_safe_file_stem()
    {
        var generator = new InlineSampleGenerator(_compiler, name: "PS Spawner (v2)!", malicious: false, source: TrivialSource);

        var sample = Assert.Single(await generator.GenerateAsync(_out, count: 1));

        Assert.Equal("PS Spawner (v2)!", generator.Name);                  // name kept verbatim for the manifest
        Assert.Equal("ps_spawner_v2_01.exe", Path.GetFileName(sample.Path)); // but the file name is sanitised
    }

    [Fact]
    public void A_sample_needs_a_name()
        => Assert.Throws<ArgumentException>(() =>
            new InlineSampleGenerator(_compiler, name: " ", malicious: false, source: TrivialSource));
}
