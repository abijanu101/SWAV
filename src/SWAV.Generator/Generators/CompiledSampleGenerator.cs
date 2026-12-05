using SWAV.Core.Models;
using SWAV.Generator.Compilation;

namespace SWAV.Generator.Generators;

// Base for sample generators that emit a compiled program per sample. A leaf supplies only its identity and a
// per-sample C# source string; this base owns naming, compilation and ordering.
//
// Two phases keep determinism while still parallelising the slow part (csc):
//   1. Build every sample's source *sequentially* from the seeded Random, so a given seed always yields the same
//      corpus regardless of scheduling.
//   2. Compile the samples *concurrently*, bounded to the core count — compilation dominates the runtime and the
//      compiles are independent.
public abstract class CompiledSampleGenerator(CodeCompiler compiler, int seed = 1) : ISampleGenerator
{
    private readonly Random _random = new(seed);

    public abstract string Name { get; }
    public abstract SampleCategory Category { get; }

    // File-name stem (…/<stem>_NN.exe) and the ground-truth label every sample from this generator carries.
    protected abstract string FileStem { get; }
    protected abstract bool IsMalicious { get; }

    // The C# source for one sample. random is the generator's seeded stream, for per-sample variation. Called
    // sequentially, so it may use the shared Random freely.
    protected abstract string BuildSource(Random random);

    public virtual async Task<IReadOnlyList<Sample>> GenerateAsync(
        string outputDirectory,
        int count,
        CancellationToken cancellationToken = default)
    {
        Directory.CreateDirectory(outputDirectory);

        // Phase 1 — sequential, deterministic.
        var plans = new (string Source, string ExePath)[count];
        for (var i = 0; i < count; i++)
        {
            var exe = Path.Combine(outputDirectory, $"{FileStem}_{i + 1:D2}.exe");
            plans[i] = (BuildSource(_random), exe);
        }

        // Phase 2 — concurrent compilation, bounded to the core count. Each sample's source is retained beside its
        // .exe (<stem>.cs): the static stage scans the small framework-dependent PE, while the dynamic stage republishes
        // that source self-contained so it runs in the vanilla (no-.NET) sandbox. See docs/wsb.md.
        var options = new ParallelOptions
        {
            CancellationToken = cancellationToken,
            MaxDegreeOfParallelism = Environment.ProcessorCount,
        };
        await Parallel.ForEachAsync(plans, options, async (plan, ct) =>
        {
            await File.WriteAllTextAsync(Path.ChangeExtension(plan.ExePath, ".cs"), plan.Source, ct);
            await compiler.CompileAsync(plan.Source, plan.ExePath, ct);
        });

        // Ordered by index, independent of completion order.
        return [.. plans.Select(p => new Sample(p.ExePath, IsMalicious))];
    }
}
