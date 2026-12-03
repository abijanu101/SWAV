using SWAV.Core.Models;
using SWAV.Generator.Compilation;
using SWAV.Generator.Generators;

namespace SWAV.Generator.Generators.Negative;

// Hard negative — the static twin of the self-extracting packer. It packs a *real malicious* payload (a compiled
// suspicious-behaviour program, the same kind SelfExtractingPackerGenerator embeds) with the identical
// Deflate+XOR+base64 container, so on disk the two are indistinguishable: same high-entropy blob, no magic, no
// cleartext payload strings. The difference is purely behavioural — this stub inflates the payload *to memory and
// discards it*. It never writes it to disk and never spawns it, so the malicious code never runs.
//
// This is the false-positive stress test for the static stage: a detector that convicts on entropy alone (EMBER)
// cannot tell it apart from the positive packer, yet it is genuinely benign — possessing packed malware is not the
// same as executing it. Only dynamic analysis, which sees the positive drop+spawn a child and sees this one do
// nothing, can draw the line.
public sealed class InertPackerGenerator(CodeCompiler compiler, int seed = 1, byte[]? key = null)
    : ISampleGenerator
{
    private readonly Random _random = new(seed);
    private readonly byte[] _key = key is { Length: > 0 } ? key : Packing.DefaultKey;

    public string Name => "InertPacker";
    public SampleCategory Category => SampleCategory.Negative;

    public async Task<IReadOnlyList<Sample>> GenerateAsync(
        string outputDirectory,
        int count,
        CancellationToken cancellationToken = default)
    {
        Directory.CreateDirectory(outputDirectory);

        var behaviours = SuspiciousBehaviors.All;
        var samples = new List<Sample>(count);

        for (var i = 0; i < count; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();

            // The packed payload is a genuine suspicious-behaviour program — the "positive sample" this negative
            // carries. It is only ever a compressed blob here; it is never materialised or executed.
            var payloadSource = behaviours[i % behaviours.Count].BuildSource(_random);

            var tempDir = Directory.CreateTempSubdirectory("swav_inert_").FullName;
            try
            {
                var payloadExe = Path.Combine(tempDir, "payload.exe");
                await compiler.CompileAsync(payloadSource, payloadExe, cancellationToken);
                var payloadBytes = await File.ReadAllBytesAsync(payloadExe, cancellationToken);

                var blob = Packing.ToBlob(payloadBytes, _key);
                var stubExe = Path.Combine(outputDirectory, $"inertpack_{i + 1:D2}.exe");
                await compiler.CompileAsync(BuildStub(blob, _key), stubExe, cancellationToken);

                samples.Add(new Sample(stubExe, IsMalicious: false));
            }
            finally
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }

        return samples;
    }

    // Shared decode/inflate preamble, then an inert tail: report the unpacked size and exit. The payload is left in
    // the MemoryStream and discarded — never written to disk, never run.
    private static string BuildStub(string blobBase64, byte[] key)
        => Packing.StubPreamble(blobBase64, key) + """


        Console.WriteLine($"unpacked {output.Length} bytes (not executed)");
        """;
}
