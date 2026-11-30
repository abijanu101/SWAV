using SWAV.Core.Models;

namespace SWAV.Generator.Generators.Negative;

/// <summary>Easy negatives: ordinary benign executables.</summary>
public sealed class BenignExecutableGenerator : ISampleGenerator
{
    public string Name => "BenignExecutable";

    public Task<IReadOnlyList<Sample>> GenerateAsync(IReadOnlyList<Sample> corpus, string outputDirectory, CancellationToken cancellationToken = default)
        => throw new NotImplementedException();
}
