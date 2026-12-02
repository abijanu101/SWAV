using SWAV.Core.Models;

namespace SWAV.Generator;

// One sample-generation technique (simple benign program, PowerShell spawner, EICAR carrier, packer, ...).
// GeneratorService runs these, asking each for a requested number of samples. Generators are standalone: they
// build their artifacts from scratch rather than reading earlier samples, so order is not significant.
public interface ISampleGenerator
{
    string Name { get; }
    SampleCategory Category { get; }

    // Produce up to count samples into outputDirectory. A generator may return fewer if it cannot make that many.
    Task<IReadOnlyList<Sample>> GenerateAsync(
        string outputDirectory,
        int count,
        CancellationToken cancellationToken = default);
}
