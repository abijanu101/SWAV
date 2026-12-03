using SWAV.Core.Detectors.Static;
using SWAV.Core.Models;

namespace SWAV.Core.Tests.Detectors;

public sealed class YaraDetectorTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("swav-yara-").FullName;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private string Write(string name, string content)
    {
        var path = Path.Combine(_dir, name);
        File.WriteAllText(path, content);
        return path;
    }

    [Fact]
    public async Task Flags_a_file_that_matches_a_rule()
    {
        var rules = Write("rules.yar", """rule M { strings: $a = "MARKER-XYZ" condition: $a }""");
        var target = Write("hit.bin", "prefix MARKER-XYZ suffix");

        using var detector = new YaraDetector(rules);
        var verdict = await detector.AnalyzeAsync(new Sample(target));

        Assert.True(verdict.IsMalicious);
        Assert.Equal("YARA", verdict.Detector);
    }

    [Fact]
    public async Task Does_not_flag_a_file_with_no_match()
    {
        var rules = Write("rules.yar", """rule M { strings: $a = "MARKER-XYZ" condition: $a }""");
        var target = Write("miss.bin", "nothing interesting here");

        using var detector = new YaraDetector(rules);
        Assert.False((await detector.AnalyzeAsync(new Sample(target))).IsMalicious);
    }

    [Fact]
    public async Task Missing_ruleset_flags_nothing()
    {
        var target = Write("x.bin", "anything");
        using var detector = new YaraDetector(Path.Combine(_dir, "absent.yar"));
        Assert.False((await detector.AnalyzeAsync(new Sample(target))).IsMalicious);
    }

    [Fact]
    public async Task Default_ruleset_compiles_and_catches_the_packer_magic()
    {
        var rules = Path.Combine(_dir, "default.yar");
        YaraRuleset.WriteDefault(rules);

        // A packed container starts with the SWAV magic — matched by the default ruleset (no EICAR on disk here).
        var packed = Path.Combine(_dir, "packed.bin");
        await File.WriteAllBytesAsync(packed, [.. "SWAVPK01"u8.ToArray(), 1, 2, 3, 4]);

        using var detector = new YaraDetector(rules);
        Assert.True((await detector.AnalyzeAsync(new Sample(packed))).IsMalicious);
    }
}
