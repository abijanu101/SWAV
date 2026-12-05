using SWAV.Runtime;

namespace SWAV.Runtime.Tests;

public sealed class SampleRunnerTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("swav-runner-test-").FullName;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    [Fact]
    public void Stage_copies_the_sample_into_the_work_directory_with_its_bytes_intact()
    {
        var source = Path.Combine(_dir, "sample.bin");
        var bytes = new byte[] { 1, 2, 3, 4, 5 };
        File.WriteAllBytes(source, bytes);
        var workDir = Path.Combine(_dir, "work");

        var staged = SampleRunner.Stage(source, workDir);

        Assert.Equal(workDir, Path.GetDirectoryName(staged));          // landed in the writable work dir
        Assert.Equal("sample.bin", Path.GetFileName(staged));          // kept its name
        Assert.Equal(bytes, File.ReadAllBytes(staged));               // exact copy
        Assert.True(File.Exists(source));                             // source left in place
    }

    [Fact]
    public void Launch_returns_null_and_does_not_throw_for_a_non_executable_sample()
    {
        var source = Path.Combine(_dir, "eicar.txt");
        File.WriteAllText(source, "not an executable");

        using var runner = new SampleRunner();
        var pid = runner.Launch(source);

        Assert.Null(pid);                 // a text file can't be started -> graceful null, not an exception
        Assert.True(runner.HasExited);    // nothing is running
    }
}
