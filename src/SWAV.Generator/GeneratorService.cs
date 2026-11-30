using SWAV.Core.Models;

namespace SWAV.Generator;

public sealed class GeneratorService(
    IEnumerable<ISampleGenerator> sampleGenerators,
    IEnumerable<IDummyFileGenerator> dummyFileGenerators,
    string outputDirectory) : IGeneratorService
{
    private readonly IReadOnlyList<ISampleGenerator> _sampleGenerators = [.. sampleGenerators];
    private readonly IReadOnlyList<IDummyFileGenerator> _dummyFileGenerators = [.. dummyFileGenerators];
    private readonly string _outputDirectory = outputDirectory;

    public Task<IReadOnlyList<Sample>> GenerateCorpusAsync(CancellationToken cancellationToken = default)
        => throw new NotImplementedException();

    public Task GenerateDummyFilesAsync(string directory, CancellationToken cancellationToken = default)
        => throw new NotImplementedException();
}
