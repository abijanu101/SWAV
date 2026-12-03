using SWAV.Core.Detectors.Static;
using SWAV.Core.Models;

namespace SWAV.Core.Tests.Detectors;

public sealed class SsdeepDetectorTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("swav-fuzz-").FullName;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private string Write(string name, byte[] content)
    {
        var path = Path.Combine(_dir, name);
        File.WriteAllBytes(path, content);
        return path;
    }

    private static byte[] Pattern(int size, int seed)
    {
        var bytes = new byte[size];
        new Random(seed).NextBytes(bytes);
        return bytes;
    }

    [Fact]
    public async Task Flags_a_near_duplicate_of_a_known_bad()
    {
        var baseContent = Pattern(8000, 1);
        var known = Write("known.bin", baseContent);
        var db = Path.Combine(_dir, "fuzz.txt");
        File.WriteAllLines(db, [SsdeepDetector.ComputeHash(known)!]);

        // Same body plus a small tail — a near-duplicate, as a repack/variant would be.
        var variant = Write("variant.bin", [.. baseContent, .. Pattern(120, 2)]);

        var verdict = await new SsdeepDetector(db, similarityThreshold: 50).AnalyzeAsync(new Sample(variant));
        Assert.True(verdict.IsMalicious);
    }

    [Fact]
    public async Task Does_not_flag_unrelated_content()
    {
        var known = Write("known.bin", Pattern(8000, 1));
        var db = Path.Combine(_dir, "fuzz.txt");
        File.WriteAllLines(db, [SsdeepDetector.ComputeHash(known)!]);

        var unrelated = Write("other.bin", Pattern(8000, 999));

        var verdict = await new SsdeepDetector(db, similarityThreshold: 50).AnalyzeAsync(new Sample(unrelated));
        Assert.False(verdict.IsMalicious);
    }

    [Fact]
    public async Task Empty_database_flags_nothing()
    {
        var file = Write("f.bin", Pattern(8000, 5));
        var verdict = await new SsdeepDetector(Path.Combine(_dir, "none.txt")).AnalyzeAsync(new Sample(file));
        Assert.False(verdict.IsMalicious);
    }
}
