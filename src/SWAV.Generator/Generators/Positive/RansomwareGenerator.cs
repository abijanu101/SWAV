using SWAV.Core.Models;

namespace SWAV.Generator.Generators.Positive;

// Positive: custom ransomware confined to the decoy directory — the strongest true positive, driving the
// behavioural and memory detectors. Payload is yours to write and vet in your own sandbox; see docs/generator.md.
// Left a contract-only stub on purpose: live destructive code is the author's call to write and verify, not
// something to one-shot generate.
public sealed class RansomwareGenerator : ISampleGenerator
{
    public string Name => "Ransomware";
    public SampleCategory Category => SampleCategory.Positive;

    public Task<IReadOnlyList<Sample>> GenerateAsync(
        string outputDirectory,
        int count,
        CancellationToken cancellationToken = default)
        => throw new NotImplementedException("See docs/generator.md.");
}
