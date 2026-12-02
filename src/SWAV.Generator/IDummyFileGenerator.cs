namespace SWAV.Generator;

// Makes the decoy documents that file-touching positives (ransomware, injector) operate on, so no real data
// is ever at risk. One implementation per file type.
public interface IDummyFileGenerator
{
    string Extension { get; }

    Task<IReadOnlyList<string>> GenerateAsync(string directory, int count, CancellationToken cancellationToken = default);
}
