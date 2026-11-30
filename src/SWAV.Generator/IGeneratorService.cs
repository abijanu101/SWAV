using SWAV.Core.Models;

namespace SWAV.Generator;

/// <summary>Generates the labelled evaluation corpus and the dummy files it operates on.</summary>
public interface IGeneratorService
{
    /// <summary>Runs every generator in order, each seeing the corpus produced so far.</summary>
    Task<IReadOnlyList<Sample>> GenerateCorpusAsync(CancellationToken cancellationToken = default);

    /// <summary>Creates the dummy files that positive samples (e.g. ransomware) are restricted to.</summary>
    Task GenerateDummyFilesAsync(string directory, CancellationToken cancellationToken = default);
}
