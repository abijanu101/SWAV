using System.Text.Json;
using SWAV.Core.Models;
using SWAV.Generator;

namespace SWAV.Generator.Tests.Generators;

public sealed class GeneratorServiceTests : IDisposable
{
    private readonly string _root = Directory.CreateTempSubdirectory("swav-gen-").FullName;

    public void Dispose() => Directory.Delete(_root, recursive: true);

    // Writes `count` trivial files and remembers the count and output dir it was handed.
    private sealed class FakeSampleGenerator(string name, SampleCategory category) : ISampleGenerator
    {
        public string Name => name;
        public SampleCategory Category => category;
        public int CountSeen { get; private set; } = -1;
        public string? OutputDirSeen { get; private set; }

        public Task<IReadOnlyList<Sample>> GenerateAsync(string outputDirectory, int count, CancellationToken ct = default)
        {
            CountSeen = count;
            OutputDirSeen = outputDirectory;
            var samples = new List<Sample>();
            for (var i = 0; i < count; i++)
            {
                var path = Path.Combine(outputDirectory, $"{name}_{i}.bin");
                File.WriteAllText(path, name);
                samples.Add(new Sample(path, category == SampleCategory.Positive));
            }
            return Task.FromResult<IReadOnlyList<Sample>>(samples);
        }
    }

    private sealed class FakeDummyGenerator(string ext) : IDummyFileGenerator
    {
        public string Extension => ext;
        public int CountSeen { get; private set; } = -1;

        public Task<IReadOnlyList<string>> GenerateAsync(string directory, int count, CancellationToken ct = default)
        {
            CountSeen = count;
            var paths = new List<string>();
            for (var i = 0; i < count; i++)
            {
                var p = Path.Combine(directory, $"dummy{i}{ext}");
                File.WriteAllText(p, "x");
                paths.Add(p);
            }
            return Task.FromResult<IReadOnlyList<string>>(paths);
        }
    }

    [Fact]
    public async Task Creates_expected_directory_layout()
    {
        var service = new GeneratorService([], [], _root, negativeCount: 0, positiveCount: 0, dummyFilesPerType: 0);

        await service.GenerateCorpusAsync();

        Assert.True(Directory.Exists(Path.Combine(_root, "samples", "negative")));
        Assert.True(Directory.Exists(Path.Combine(_root, "samples", "positive")));
        Assert.True(Directory.Exists(Path.Combine(_root, "dummies")));
    }

    [Fact]
    public async Task Routes_output_by_category()
    {
        var neg = new FakeSampleGenerator("neg", SampleCategory.Negative);
        var pos = new FakeSampleGenerator("pos", SampleCategory.Positive);
        var service = new GeneratorService([neg, pos], [], _root, negativeCount: 1, positiveCount: 1, dummyFilesPerType: 0);

        await service.GenerateCorpusAsync();

        Assert.Equal(Path.Combine(_root, "samples", "negative"), neg.OutputDirSeen);
        Assert.Equal(Path.Combine(_root, "samples", "positive"), pos.OutputDirSeen);
        Assert.True(File.Exists(Path.Combine(_root, "samples", "negative", "neg_0.bin")));
        Assert.True(File.Exists(Path.Combine(_root, "samples", "positive", "pos_0.bin")));
    }

    [Fact]
    public async Task Splits_counts_evenly_across_generators_of_a_category()
    {
        var a = new FakeSampleGenerator("a", SampleCategory.Negative);
        var b = new FakeSampleGenerator("b", SampleCategory.Negative);
        var c = new FakeSampleGenerator("c", SampleCategory.Negative);
        // 10 across 3 -> 4, 3, 3 (remainder to the earliest).
        var service = new GeneratorService([a, b, c], [], _root, negativeCount: 10, positiveCount: 0, dummyFilesPerType: 0);

        var corpus = await service.GenerateCorpusAsync();

        Assert.Equal(4, a.CountSeen);
        Assert.Equal(3, b.CountSeen);
        Assert.Equal(3, c.CountSeen);
        Assert.Equal(10, corpus.Count);
    }

    [Fact]
    public void SplitEvenly_distributes_remainder_to_the_earliest()
    {
        Assert.Equal([4, 3, 3], GeneratorService.SplitEvenly(10, 3));
        Assert.Equal([5, 5], GeneratorService.SplitEvenly(10, 2));
        Assert.Equal([], GeneratorService.SplitEvenly(10, 0));
        Assert.Equal([0, 0, 0], GeneratorService.SplitEvenly(0, 3));
    }

    [Fact]
    public async Task Runs_each_dummy_generator_with_configured_count()
    {
        var docx = new FakeDummyGenerator(".docx");
        var xlsx = new FakeDummyGenerator(".xlsx");
        var service = new GeneratorService([], [docx, xlsx], _root, negativeCount: 0, positiveCount: 0, dummyFilesPerType: 3);

        await service.GenerateCorpusAsync();

        Assert.Equal(3, docx.CountSeen);
        Assert.Equal(3, xlsx.CountSeen);
        Assert.Equal(6, Directory.GetFiles(Path.Combine(_root, "dummies")).Length);
    }

    [Fact]
    public async Task Writes_manifest_with_labels_and_provenance()
    {
        var neg = new FakeSampleGenerator("neg", SampleCategory.Negative);
        var pos = new FakeSampleGenerator("pos", SampleCategory.Positive);
        var service = new GeneratorService([neg, pos], [], _root, negativeCount: 1, positiveCount: 1, dummyFilesPerType: 0);

        await service.GenerateCorpusAsync();

        using var doc = JsonDocument.Parse(File.ReadAllText(Path.Combine(_root, "manifest.json")));
        var entries = doc.RootElement.EnumerateArray().ToList();
        Assert.Equal(2, entries.Count);

        var negEntry = entries.Single(e => e.GetProperty("generator").GetString() == "neg");
        Assert.False(negEntry.GetProperty("malicious").GetBoolean());
        Assert.Equal("samples/negative/neg_0.bin", negEntry.GetProperty("path").GetString());

        var posEntry = entries.Single(e => e.GetProperty("generator").GetString() == "pos");
        Assert.True(posEntry.GetProperty("malicious").GetBoolean());
    }
}
