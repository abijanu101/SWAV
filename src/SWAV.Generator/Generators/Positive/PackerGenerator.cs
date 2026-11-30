using SWAV.Core.Models;

namespace SWAV.Generator.Generators.Positive;

/// <summary>A custom packer applied to another positive sample.</summary>
public sealed class PackerGenerator : ISampleGenerator
{
    public string Name => "Packer";

    public Task<IReadOnlyList<Sample>> GenerateAsync(IReadOnlyList<Sample> corpus, string outputDirectory, CancellationToken cancellationToken = default)
        => throw new NotImplementedException();
}
