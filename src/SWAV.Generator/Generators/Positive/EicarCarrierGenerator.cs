using SWAV.Generator.Compilation;
using SWAV.Generator.Generators;

namespace SWAV.Generator.Generators.Positive;

// Positive: a trivial, runnable hello-world program carrying an EICAR variant as overlay data appended to the
// compiled PE. The program itself does nothing harmful — the point is static detection: a signature/fuzzy
// scanner must catch the embedded EICAR. Rotating through the variants (see EicarVariants) means the on-disk
// bytes differ per sample, so this exercises fuzzy matching against the detector's single canonical pattern
// rather than exact-hash matching.
//
// The variant bytes are appended after compilation rather than baked into the source, so the real EICAR string
// never passes through the temporary .cs file — only into the finished sample. The marker defaults to the EICAR
// variants; tests override it with a harmless stand-in to stay Defender-safe.
public sealed class EicarCarrierGenerator : CompiledSampleGenerator
{
    private readonly IReadOnlyList<byte[]> _variants;

    public EicarCarrierGenerator(CodeCompiler compiler, int seed = 1, IReadOnlyList<byte[]>? variants = null)
        : base(compiler, seed)
        => _variants = variants is { Count: > 0 } ? variants : EicarVariants.All();

    public override string Name => "EicarCarrier";
    public override SampleCategory Category => SampleCategory.Positive;
    protected override string FileStem => "eicar";
    protected override bool IsMalicious => true;

    protected override string BuildSource(Random random)
        => Template.Replace("__TOKEN__", random.Next(100_000, 999_999).ToString());

    protected override async Task PostProcessAsync(string exePath, int index, CancellationToken cancellationToken)
    {
        // Rotate through the variants by index so a run spreads samples across all of them, deterministically and
        // independent of the (concurrent) completion order.
        var variant = _variants[index % _variants.Count];
        await using var stream = new FileStream(exePath, FileMode.Append);
        await stream.WriteAsync(variant, cancellationToken);
    }

    private const string Template = """
        using System;
        Console.WriteLine("hello __TOKEN__");
        """;
}
