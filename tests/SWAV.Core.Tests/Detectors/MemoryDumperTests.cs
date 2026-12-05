using SWAV.Core.Detectors.Dynamic;

namespace SWAV.Core.Tests.Detectors;

public sealed class MemoryDumperTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("swav-mem-test-").FullName;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    [Fact]
    public void Is_unavailable_when_winpmem_is_missing()
    {
        var dumper = new MemoryDumper(_dir, Path.Combine(_dir, "no-such-winpmem.exe"));

        Assert.False(dumper.IsAvailable);
    }

    [Fact]
    public void Is_available_when_winpmem_is_present()
    {
        var exe = Path.Combine(_dir, "winpmem_mini_x64.exe");
        File.WriteAllBytes(exe, [0x4D, 0x5A]);   // any file suffices for the presence check

        var dumper = new MemoryDumper(_dir, exe);

        Assert.True(dumper.IsAvailable);
    }

    [Fact]
    public async Task Dump_returns_null_without_capturing_when_winpmem_is_absent()
    {
        var dumper = new MemoryDumper(_dir, Path.Combine(_dir, "absent.exe"));

        Assert.Null(await dumper.DumpAsync());
        Assert.False(File.Exists(Path.Combine(_dir, MemoryDumper.DumpFileName)));
    }
}
