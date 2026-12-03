using dnYara;
using SWAV.Core.Models;

namespace SWAV.Core.Detectors.Static;

/// <summary>
/// YARA rule-based pattern matching, backed by the real libyara engine (via dnYara). Compiles a <c>.yar</c>
/// ruleset once at construction, then scans each sample's bytes; any matching rule is a malicious verdict. A
/// missing ruleset means nothing matches.
/// </summary>
public sealed class YaraDetector : IStaticDetector, IDisposable
{
    private readonly YaraContext? _context;
    private readonly CompiledRules? _rules;
    private readonly Scanner? _scanner;

    public YaraDetector(string rulesPath)
    {
        if (!File.Exists(rulesPath))
            return;

        // libyara keeps global state; the context lives as long as the detector (the whole run).
        _context = new YaraContext();
        using var compiler = new Compiler();
        // Read the text and add as a string rather than AddRuleFile, which holds the .yar file open.
        compiler.AddRuleString(File.ReadAllText(rulesPath));
        _rules = compiler.Compile();
        _scanner = new Scanner();
    }

    public string Name => "YARA";

    public Task<DetectorVerdict> AnalyzeAsync(Sample sample, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (_rules is null || _scanner is null || !File.Exists(sample.Path))
            return Task.FromResult(DetectorVerdict.Definitive(Name, false));

        var matches = _scanner.ScanFile(sample.Path, _rules);
        return Task.FromResult(DetectorVerdict.Definitive(Name, matches.Count > 0));
    }

    public void Dispose()
    {
        _rules?.Dispose();
        _context?.Dispose();
    }
}
