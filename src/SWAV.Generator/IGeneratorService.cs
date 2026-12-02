using SWAV.Core.Models;

namespace SWAV.Generator;

// Builds the labelled evaluation corpus and the decoy files it operates on.
public interface IGeneratorService
{
    Task<IReadOnlyList<Sample>> GenerateCorpusAsync(CancellationToken cancellationToken = default);

    Task GenerateDummyFilesAsync(string directory, CancellationToken cancellationToken = default);
}
