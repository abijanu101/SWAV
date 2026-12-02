using SWAV.Core.Models;
using SWAV.Generator.Compilation;

namespace SWAV.Generator.Generators;

// Base for sample generators that emit a compiled program per sample. Handles the count loop, naming and
// compilation; a leaf only supplies its identity and a per-sample C# source string. Seeded so runs repeat and
// so each sample's source differs slightly (distinct bytes, distinct hashes) without changing behaviour.
public abstract class CompiledSampleGenerator(CodeCompiler compiler, int seed = 1) : ISampleGenerator
{
    private readonly Random _random = new(seed);

    public abstract string Name { get; }
    public abstract SampleCategory Category { get; }

    // File-name stem (…/<stem>_01.exe) and the ground-truth label every sample from this generator carries.
    protected abstract string FileStem { get; }
    protected abstract bool IsMalicious { get; }

    // The C# source for one sample. random is the generator's seeded stream, for per-sample variation.
    protected abstract string BuildSource(Random random);

    // Optional hook after compilation (e.g. appending EICAR bytes to the produced PE).
    protected virtual Task PostProcessAsync(string exePath, Random random, CancellationToken cancellationToken)
        => Task.CompletedTask;

    public async Task<IReadOnlyList<Sample>> GenerateAsync(
        string outputDirectory,
        int count,
        CancellationToken cancellationToken = default)
    {
        Directory.CreateDirectory(outputDirectory);

        var samples = new List<Sample>(count);
        for (var i = 0; i < count; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();

            var exe = Path.Combine(outputDirectory, $"{FileStem}_{i + 1:D2}.exe");
            await compiler.CompileAsync(BuildSource(_random), exe, cancellationToken);
            await PostProcessAsync(exe, _random, cancellationToken);

            samples.Add(new Sample(exe, IsMalicious));
        }

        return samples;
    }
}
