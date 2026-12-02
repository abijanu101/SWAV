using SWAV.Generator.Compilation;
using SWAV.Generator.Generators;

namespace SWAV.Generator.Generators.Negative;

// Easy negatives: trivial, obviously harmless programs — print a line, do some arithmetic, sleep briefly. They
// exercise the detectors' benign baseline and should never trip anything.
public sealed class SimpleBenignGenerator(CodeCompiler compiler, int seed = 1)
    : CompiledSampleGenerator(compiler, seed)
{
    public override string Name => "SimpleBenign";
    public override SampleCategory Category => SampleCategory.Negative;
    protected override string FileStem => "benign";
    protected override bool IsMalicious => false;

    protected override string BuildSource(Random random)
    {
        var a = random.Next(1, 1000);
        var b = random.Next(1, 1000);
        var sleep = random.Next(50, 250);
        return Template
            .Replace("__A__", a.ToString())
            .Replace("__B__", b.ToString())
            .Replace("__SLEEP__", sleep.ToString());
    }

    private const string Template = """
        using System;
        using System.Threading;

        int a = __A__, b = __B__;
        long sum = 0;
        for (int i = a; i <= b; i++) sum += i;
        Console.WriteLine($"sum({a}..{b}) = {sum}");
        Thread.Sleep(__SLEEP__);
        Console.WriteLine("done");
        """;
}
