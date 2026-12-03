using SWAV.Core.Models;
using SWAV.Generator.Compilation;
using SWAV.Generator.Generators;

namespace SWAV.Generator.Generators.Positive;

// Positive: a real self-extracting packer — the static-evasion showcase. It compiles a suspicious-behaviour
// payload (see SuspiciousBehaviors), compresses + XOR-obfuscates it, and embeds the blob (base64) inside a freshly
// compiled C# stub. On disk the payload's code and strings are gone, so signature/YARA/ssdeep find nothing to
// match and the stub looks like an ordinary small program — it passes the static stage. When run, the stub
// decodes → decompresses → drops the payload to a temp file and launches it as a child process, so the malicious
// behaviour only appears at runtime, where the dynamic stage can catch it.
//
// Unlike the byte-container PackerGenerator, there is no telltale magic header, and the output is a runnable PE.
public sealed class SelfExtractingPackerGenerator(CodeCompiler compiler, int seed = 1, byte[]? key = null)
    : ISampleGenerator
{
    private readonly Random _random = new(seed);
    private readonly byte[] _key = key is { Length: > 0 } ? key : Packing.DefaultKey;

    public string Name => "SelfExtractingPacker";
    public SampleCategory Category => SampleCategory.Positive;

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

            var payloadSource = behaviours[i % behaviours.Count].BuildSource(_random);

            // Build the payload in its own temp dir under a fixed name, so its assembly identity (and therefore its
            // bytes, with csc /deterministic) stay reproducible.
            var tempDir = Directory.CreateTempSubdirectory("swav_pack_").FullName;
            try
            {
                var payloadExe = Path.Combine(tempDir, "payload.exe");
                await compiler.CompileAsync(payloadSource, payloadExe, cancellationToken);
                var payloadBytes = await File.ReadAllBytesAsync(payloadExe, cancellationToken);

                var blob = Packing.ToBlob(payloadBytes, _key);
                var stubExe = Path.Combine(outputDirectory, $"sxpacked_{i + 1:D2}.exe");
                await compiler.CompileAsync(BuildStub(blob, _key), stubExe, cancellationToken);

                samples.Add(new Sample(stubExe, IsMalicious: true));
            }
            finally
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }

        return samples;
    }

    // Shared decode/inflate preamble, then the malicious tail: drop the inflated payload to a temp dir and launch
    // it as a child process. The payload only exists — as a file and as a running process — at this point.
    private static string BuildStub(string blobBase64, byte[] key)
        => Packing.StubPreamble(blobBase64, key) + """


        var dir = Path.Combine(Path.GetTempPath(), "swav_sx_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        var exe = Path.Combine(dir, "payload.exe");
        File.WriteAllBytes(exe, output.ToArray());
        File.WriteAllText(Path.ChangeExtension(exe, ".runtimeconfig.json"),
            "{\"runtimeOptions\":{\"tfm\":\"net10.0\",\"framework\":{\"name\":\"Microsoft.NETCore.App\",\"version\":\"10.0.0\"},\"rollForward\":\"LatestMinor\"}}");

        var psi = new ProcessStartInfo("dotnet", "\"" + exe + "\"") { UseShellExecute = false };
        using var proc = Process.Start(psi);
        proc?.WaitForExit();
        """;
}
