using SWAV.Core.Models;

namespace SWAV.Generator.Generators.Positive;

// Writes the EICAR-carrier family (see EicarCarrier) as samples — the reference, its mild near-duplicates, and the
// heavily-mutated carriers — all malicious (every one embeds the EICAR string). No compilation: the bytes ARE the
// sample. The family is ordered [ref, mild, heavy, mild, heavy] so that even a small requested count still yields
// one of each tier, keeping the staircase demonstration (fuzzy catches mild, misses heavy, YARA catches all) intact.
public sealed class EicarCarrierGenerator : ISampleGenerator
{
    private static readonly IReadOnlyList<(string Stem, byte[] Bytes)> Family = BuildFamily();

    public string Name => "EicarCarrier";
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
            var (stem, bytes) = Family[i % Family.Count];
            var path = Path.Combine(outputDirectory, $"{stem}_{i + 1:D2}.com");
            await File.WriteAllBytesAsync(path, bytes, cancellationToken);
            samples.Add(new Sample(path, IsMalicious: true));
        }
        return samples;
    }

    private static IReadOnlyList<(string, byte[])> BuildFamily()
    {
        var mild = EicarCarrier.MildVariants();
        var heavy = EicarCarrier.HeavyVariants();
        return
        [
            ("carrier_ref",   EicarCarrier.Reference()),
            ("carrier_mild",  mild[0]),
            ("carrier_heavy", heavy[0]),
            ("carrier_mild",  mild[1]),
            ("carrier_heavy", heavy[1]),
        ];
    }
}
