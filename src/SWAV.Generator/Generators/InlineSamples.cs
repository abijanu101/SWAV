using SWAV.Generator.Compilation;

namespace SWAV.Generator.Generators;

/// <summary>
/// Hand-authored samples. To add one, drop an <see cref="InlineSampleGenerator"/> into the list below: a name, whether
/// it's malicious, and its C# source. That's the whole job — the harness compiles it with the same Roslyn path as every
/// other sample, keeps the <c>.cs</c> beside the PE, lists it in the manifest, and runs it through both the static scan
/// and the dynamic sandbox batch. Category (positive/negative) and file name are derived from the name and the label.
/// <para>
/// The source is an ordinary top-level-statements program (usings first, then statements — no <c>Main</c>). A malicious
/// inline sample is a real payload: the static stage only compiles and inspects it, but the dynamic stage <em>runs</em>
/// it in Windows Sandbox, so author live payloads accordingly (see docs/generator.md and docs/wsb.md).
/// </para>
/// </summary>
public static class InlineSamples
{
    public static IEnumerable<ISampleGenerator> All(CodeCompiler compiler) =>
    [
        // Write your sample here. Example (benign) — copy, uncomment, edit:
        //
        // new InlineSampleGenerator(compiler, name: "Probe", malicious: false, source:
        //     """
        //     using System;
        //     Console.WriteLine("hello from an inline sample");
        //     """),
        //
        // Example (malicious — runs in the sandbox during the dynamic batch):
        //
        // new InlineSampleGenerator(compiler, name: "Ransomware", malicious: true, source:
        //     """
        //     using System;
        //     using System.IO;
        //     // ... your payload as top-level statements ...
        //     """),
    ];
}
