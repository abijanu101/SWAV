using SWAV.Generator.Compilation;
using SWAV.Generator.Generators;

namespace SWAV.Generator.Generators.Negative;

// Hard negative: a program that launches PowerShell — the classic "process spawned powershell" behavioural
// signal — but the command is harmless (it just prints). Stress-tests the behavioural detector for false
// positives: it should flag the pattern yet not convict.
public sealed class PowerShellSpawnerGenerator(CodeCompiler compiler, int seed = 1)
    : CompiledSampleGenerator(compiler, seed)
{
    public override string Name => "PowerShellSpawner";
    public override SampleCategory Category => SampleCategory.Negative;
    protected override string FileStem => "ps_spawn";
    protected override bool IsMalicious => false;

    protected override string BuildSource(Random random) => SuspiciousBehaviors.PowerShellSpawn.BuildSource(random);
}
