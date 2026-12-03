using System.Text.Json;
using System.Text.Json.Serialization;
using SWAV.Core.Models;

namespace SWAV.Generator;

// Builds the corpus under outputDirectory:
//
//   <outputDirectory>/
//     samples/negative/   negative-category generators
//     samples/positive/   positive-category generators
//     dummies/            decoy documents
//     manifest.json       one { path, malicious, generator } per sample
//
// It only routes generators and splits the requested sample counts across them; it knows nothing about any one
// technique. negativeCount is divided as evenly as possible across the negative generators, positiveCount across
// the positive ones (remainder handed to the earliest generators). outputDirectory is wiped at the start of every
// run, so each corpus is a clean rebuild with no leftovers from a prior generator set.
public sealed class GeneratorService(
    IEnumerable<ISampleGenerator> sampleGenerators,
    IEnumerable<IDummyFileGenerator> dummyFileGenerators,
    string outputDirectory,
    int negativeCount = 20,
    int positiveCount = 20,
    int dummyFilesPerType = 10) : IGeneratorService
{
    private readonly IReadOnlyList<ISampleGenerator> _sampleGenerators = [.. sampleGenerators];
    private readonly IReadOnlyList<IDummyFileGenerator> _dummyFileGenerators = [.. dummyFileGenerators];
    private readonly string _outputDirectory = Path.GetFullPath(outputDirectory);

    private string NegativeDirectory => Path.Combine(_outputDirectory, "samples", "negative");
    private string PositiveDirectory => Path.Combine(_outputDirectory, "samples", "positive");
    private string DummiesDirectory => Path.Combine(_outputDirectory, "dummies");
    private string ManifestPath => Path.Combine(_outputDirectory, "manifest.json");

    public async Task<IReadOnlyList<Sample>> GenerateCorpusAsync(CancellationToken cancellationToken = default)
    {
        // Wipe any previous corpus so a run never leaves orphaned samples (e.g. from a removed generator) that the
        // manifest no longer lists. The whole output tree holds only generated artifacts — inputs such as the YARA
        // ruleset and the EMBER model live outside it — so clearing it wholesale is safe.
        if (Directory.Exists(_outputDirectory))
            Directory.Delete(_outputDirectory, recursive: true);

        Directory.CreateDirectory(NegativeDirectory);
        Directory.CreateDirectory(PositiveDirectory);

        // Decoys first, so file-touching positives (e.g. the ransomware, once written) have targets.
        await GenerateDummyFilesAsync(DummiesDirectory, cancellationToken);

        var provenance = new List<(Sample Sample, string Generator)>();

        await RunCategoryAsync(SampleCategory.Negative, NegativeDirectory, negativeCount, provenance, cancellationToken);
        await RunCategoryAsync(SampleCategory.Positive, PositiveDirectory, positiveCount, provenance, cancellationToken);

        await WriteManifestAsync(provenance, cancellationToken);
        return [.. provenance.Select(p => p.Sample)];
    }

    private async Task RunCategoryAsync(
        SampleCategory category,
        string targetDirectory,
        int total,
        List<(Sample Sample, string Generator)> provenance,
        CancellationToken cancellationToken)
    {
        var generators = _sampleGenerators.Where(g => g.Category == category).ToList();
        var counts = SplitEvenly(total, generators.Count);

        for (var i = 0; i < generators.Count; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (counts[i] == 0)
                continue;

            var produced = await generators[i].GenerateAsync(targetDirectory, counts[i], cancellationToken);
            foreach (var sample in produced)
                provenance.Add((sample, generators[i].Name));
        }
    }

    // Distributes total across parts as evenly as possible, giving the remainder to the earliest parts.
    public static int[] SplitEvenly(int total, int parts)
    {
        if (parts <= 0)
            return [];

        var baseShare = total / parts;
        var remainder = total % parts;
        return [.. Enumerable.Range(0, parts).Select(i => baseShare + (i < remainder ? 1 : 0))];
    }

    public async Task GenerateDummyFilesAsync(string directory, CancellationToken cancellationToken = default)
    {
        Directory.CreateDirectory(directory);

        foreach (var generator in _dummyFileGenerators)
        {
            cancellationToken.ThrowIfCancellationRequested();
            await generator.GenerateAsync(directory, dummyFilesPerType, cancellationToken);
        }
    }

    private async Task WriteManifestAsync(
        IReadOnlyList<(Sample Sample, string Generator)> provenance,
        CancellationToken cancellationToken)
    {
        // Paths are stored relative with forward slashes so a corpus is portable and diffs cleanly.
        var entries = provenance
            .Select(p => new ManifestEntry(
                Path.GetRelativePath(_outputDirectory, p.Sample.Path).Replace('\\', '/'),
                p.Sample.IsMalicious ?? false,
                p.Generator))
            .ToList();

        await using var stream = File.Create(ManifestPath);
        await JsonSerializer.SerializeAsync(stream, entries, ManifestJsonOptions, cancellationToken);
    }

    private static readonly JsonSerializerOptions ManifestJsonOptions = new() { WriteIndented = true };

    private sealed record ManifestEntry(
        [property: JsonPropertyName("path")] string Path,
        [property: JsonPropertyName("malicious")] bool Malicious,
        [property: JsonPropertyName("generator")] string Generator);
}
