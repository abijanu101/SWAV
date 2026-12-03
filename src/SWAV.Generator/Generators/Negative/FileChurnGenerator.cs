using SWAV.Generator.Compilation;
using SWAV.Generator.Generators;

namespace SWAV.Generator.Generators.Negative;

// Hard negative: rapid create/modify/delete churn in a private temp folder — the file-access pattern of
// ransomware — but confined to a folder the program makes and deletes, touching no real data. A false-positive
// stress test for the behavioural detector.
public sealed class FileChurnGenerator(CodeCompiler compiler, int seed = 1)
    : CompiledSampleGenerator(compiler, seed)
{
    public override string Name => "FileChurn";
    public override SampleCategory Category => SampleCategory.Negative;
    protected override string FileStem => "churn";
    protected override bool IsMalicious => false;

    protected override string BuildSource(Random random) => SuspiciousBehaviors.FileChurn.BuildSource(random);
}
