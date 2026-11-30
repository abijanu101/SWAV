using SWAV.Core.Models;

namespace SWAV.Generator;

/// <summary>Produces one category of labelled samples for the evaluation corpus.</summary>
public interface ISampleGenerator
{
    string Name { get; }

    /// <summary>
    /// Generates samples into <paramref name="outputDirectory"/>. <paramref name="corpus"/> holds the samples produced
    /// by earlier generators, for categories derived from them (e.g. EICAR appended to negatives, packed positives).
    /// </summary>
    Task<IReadOnlyList<Sample>> GenerateAsync(IReadOnlyList<Sample> corpus, string outputDirectory, CancellationToken cancellationToken = default);
}
