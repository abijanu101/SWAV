using SWAV.Core.Models;

namespace SWAV.Generator.Generators.Positive;

/// <summary>EICAR test string variants appended to negative samples.</summary>
public sealed class EicarAppendGenerator : ISampleGenerator
{
    public string Name => "EicarAppend";

    public Task<IReadOnlyList<Sample>> GenerateAsync(IReadOnlyList<Sample> corpus, string outputDirectory, CancellationToken cancellationToken = default)
        => throw new NotImplementedException();
}
