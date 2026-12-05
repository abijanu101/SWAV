using SWAV.Core.Models;
using SWAV.Generator.Compilation;

namespace SWAV.Generator.Generators;

/// <summary>
/// A sample you author by hand: give it a name, say whether it's malicious, and write its C# source once — the harness
/// compiles and wires it exactly like every generator-produced sample (retained <c>.cs</c> beside a framework-dependent
/// PE, a manifest entry, and straight into the static and dynamic scans). No new class or registration ceremony: add an
/// entry to <see cref="InlineSamples"/> and you're done.
/// <para>
/// The <c>source</c> is an ordinary top-level-statements program — the same shape the other generators emit (usings at
/// the top, then statements; no <c>Main</c>). Category and file stem are derived from the name and the malicious flag,
/// so there's nothing else to fill in. For N varied samples from one seeded template, use the <c>Func&lt;Random,string&gt;</c>
/// overload with a <c>count</c>; the default is a single authored program.
/// </para>
/// </summary>
public sealed class InlineSampleGenerator : CompiledSampleGenerator
{
    private readonly Func<Random, string> _source;
    private readonly int _count;

    public override string Name { get; }
    public override SampleCategory Category { get; }
    protected override string FileStem { get; }
    protected override bool IsMalicious { get; }

    /// <summary>One hand-written sample: just a name, a malicious flag, and its C# source.</summary>
    public InlineSampleGenerator(CodeCompiler compiler, string name, bool malicious, string source, int seed = 1)
        : this(compiler, name, malicious, _ => source, count: 1, seed) { }

    /// <summary>N varied samples from a seeded template (<paramref name="source"/> is called once per sample).</summary>
    public InlineSampleGenerator(CodeCompiler compiler, string name, bool malicious, Func<Random, string> source,
        int count = 1, int seed = 1)
        : base(compiler, seed)
    {
        if (string.IsNullOrWhiteSpace(name)) throw new ArgumentException("A sample needs a name.", nameof(name));
        if (count < 1) throw new ArgumentOutOfRangeException(nameof(count), "A sample count must be at least 1.");

        Name = name;
        IsMalicious = malicious;
        Category = malicious ? SampleCategory.Positive : SampleCategory.Negative;   // the corpus split follows the label
        FileStem = Stem(name);
        _source = source;
        _count = count;
    }

    protected override string BuildSource(Random random) => _source(random);

    // An inline sample is a specific authored program, not a share of a category budget: emit exactly its own count,
    // ignoring the per-generator split GeneratorService would otherwise hand it.
    public override Task<IReadOnlyList<Sample>> GenerateAsync(
        string outputDirectory, int count, CancellationToken cancellationToken = default)
        => base.GenerateAsync(outputDirectory, _count, cancellationToken);

    // Derive a safe file stem from the name: lower-cased, non-alphanumerics collapsed to '_'. ("PS Spawner" -> "ps_spawner")
    private static string Stem(string name)
    {
        var chars = name.Trim().ToLowerInvariant()
            .Select(c => char.IsLetterOrDigit(c) ? c : '_')
            .ToArray();
        var stem = new string(chars).Trim('_');
        while (stem.Contains("__")) stem = stem.Replace("__", "_");
        return stem.Length == 0 ? "sample" : stem;
    }
}
