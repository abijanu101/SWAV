namespace SWAV.Generator;

/// <summary>Produces plausible-looking user documents of one file type for positive samples to target.</summary>
public interface IDummyFileGenerator
{
    string Extension { get; }

    Task<IReadOnlyList<string>> GenerateAsync(string directory, int count, CancellationToken cancellationToken = default);
}
