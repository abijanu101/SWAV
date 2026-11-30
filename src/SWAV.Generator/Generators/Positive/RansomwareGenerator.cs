using SWAV.Core.Models;

namespace SWAV.Generator.Generators.Positive;

/// <summary>Custom ransomware restricted to dummy files in a hardcoded directory.</summary>
public sealed class RansomwareGenerator : ISampleGenerator
{
    public string Name => "Ransomware";

    public Task<IReadOnlyList<Sample>> GenerateAsync(IReadOnlyList<Sample> corpus, string outputDirectory, CancellationToken cancellationToken = default)
        => throw new NotImplementedException();
}
