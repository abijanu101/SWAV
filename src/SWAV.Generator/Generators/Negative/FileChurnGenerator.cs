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

    protected override string BuildSource(Random random)
        => Template
            .Replace("__TAG__", random.Next(100_000, 999_999).ToString())
            .Replace("__ROUNDS__", random.Next(30, 80).ToString());

    private const string Template = """
        using System;
        using System.IO;

        string work = Path.Combine(Path.GetTempPath(), "swav_churn___TAG__");
        Directory.CreateDirectory(work);
        try
        {
            for (int i = 0; i < __ROUNDS__; i++)
            {
                string f = Path.Combine(work, $"f{i}.dat");
                File.WriteAllText(f, Guid.NewGuid().ToString());
                File.AppendAllText(f, "rewritten");
                File.Delete(f);
            }
            Console.WriteLine("churn done");
        }
        finally
        {
            try { Directory.Delete(work, true); } catch { }
        }
        """;
}
