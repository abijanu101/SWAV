using SWAV.Core.Models;

namespace SWAV.Generator.Generators.Positive;

/// <summary>Executables that inject EICAR into other executables, restricted to the dummy directory.</summary>
public sealed class EicarInjectorGenerator : ISampleGenerator
{
    public string Name => "EicarInjector";

    public Task<IReadOnlyList<Sample>> GenerateAsync(IReadOnlyList<Sample> corpus, string outputDirectory, CancellationToken cancellationToken = default)
        => throw new NotImplementedException();
}
