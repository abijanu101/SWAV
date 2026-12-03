using SWAV.Generator.Compilation;
using SWAV.Generator.Generators;

namespace SWAV.Generator.Generators.Negative;

// Hard negative: briefly opens a loopback TCP listener, accepts nothing, then closes — the "process opened a
// listening socket" signal a C2 beacon would raise — but bound to 127.0.0.1 with no real network activity. A
// false-positive stress test for the behavioural detector.
public sealed class LoopbackBeaconGenerator(CodeCompiler compiler, int seed = 1)
    : CompiledSampleGenerator(compiler, seed)
{
    public override string Name => "LoopbackBeacon";
    public override SampleCategory Category => SampleCategory.Negative;
    protected override string FileStem => "beacon";
    protected override bool IsMalicious => false;

    protected override string BuildSource(Random random) => SuspiciousBehaviors.LoopbackBeacon.BuildSource(random);
}
