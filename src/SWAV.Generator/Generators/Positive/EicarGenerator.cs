using SWAV.Core.Models;

namespace SWAV.Generator.Generators.Positive;

// Positive: the EICAR antivirus test file — the industry's harmless, inert sample that every scanner flags. We
// write the canonical 68-byte string and its spec-permitted whitespace variants (see EicarVariants), one per file,
// rotating through them.
//
// This is deliberately cherry-picked to drive the staircase evaluation (docs/results.md): the signature database
// is seeded with ONLY the canonical EICAR hash. So the exact SHA-256 detector catches a canonical file but MISSES
// every whitespace variant — a single extra byte changes the whole hash — even though fuzzy (ssdeep) and content
// (YARA) matching still catch them. That gap is precisely why signatures alone are not enough, which is the lesson
// this project exists to make concrete.
public sealed class EicarGenerator(IReadOnlyList<byte[]>? variants = null) : ISampleGenerator
{
    // Tests pass a harmless stand-in so the real EICAR string is never written to disk mid-test.
    private readonly IReadOnlyList<byte[]> _variants = variants is { Count: > 0 } ? variants : EicarVariants.All();

    public string Name => "Eicar";
    public SampleCategory Category => SampleCategory.Positive;

    public async Task<IReadOnlyList<Sample>> GenerateAsync(
        string outputDirectory, int count, CancellationToken cancellationToken = default)
    {
        Directory.CreateDirectory(outputDirectory);

        var samples = new List<Sample>(count);
        for (var i = 0; i < count; i++)
        {
            var path = Path.Combine(outputDirectory, $"eicar_{i + 1:D2}.com");
            await File.WriteAllBytesAsync(path, _variants[i % _variants.Count], cancellationToken);
            samples.Add(new Sample(path, IsMalicious: true));
        }
        return samples;
    }
}
