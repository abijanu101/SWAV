using SWAV.Core.Detectors.Static;
using SWAV.Core.Models;

namespace SWAV.Core.Tests.Detectors;

public sealed class SignatureDetectorTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("swav-sig-").FullName;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private string Write(string name, string content)
    {
        var path = Path.Combine(_dir, name);
        File.WriteAllText(path, content);
        return path;
    }

    [Fact]
    public void Flags_a_hash_in_the_database()
    {
        var file = Write("bad.exe", "malicious content");
        var db = Path.Combine(_dir, "sigs.txt");
        File.WriteAllLines(db, ["# known bad", SignatureDetector.ComputeHash(file)]);

        var verdict = new SignatureDetector(db).Analyze(new Sample(file));

        Assert.True(verdict.IsMalicious);
        Assert.Equal("Signature", verdict.Detector);
    }

    [Fact]
    public void Does_not_flag_an_unknown_hash()
    {
        var file = Write("ok.exe", "benign");
        var db = Path.Combine(_dir, "sigs.txt");
        File.WriteAllLines(db, ["0000000000000000000000000000000000000000000000000000000000000000"]);

        Assert.False((new SignatureDetector(db).Analyze(new Sample(file))).IsMalicious);
    }

    [Fact]
    public void Missing_database_flags_nothing()
    {
        var file = Write("ok.exe", "x");
        Assert.False((new SignatureDetector(Path.Combine(_dir, "nope.txt")).Analyze(new Sample(file))).IsMalicious);
    }

    [Fact]
    public void Missing_file_is_benign()
    {
        var verdict = new SignatureDetector(Path.Combine(_dir, "db.txt"))
            .Analyze(new Sample(Path.Combine(_dir, "ghost.exe")));
        Assert.False(verdict.IsMalicious);
    }
}
