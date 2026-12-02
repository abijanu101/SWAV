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

    protected override string BuildSource(Random random)
        => Template.Replace("__TOKEN__", random.Next(100_000, 999_999).ToString());

    private const string Template = """
        using System;
        using System.Diagnostics;

        var psi = new ProcessStartInfo("powershell",
            "-NoProfile -NonInteractive -Command \"Write-Output 'benign-__TOKEN__'\"")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        using var p = Process.Start(psi);
        p?.WaitForExit();
        Console.WriteLine("spawned __TOKEN__");
        """;
}
