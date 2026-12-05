using SWAV.Core.Detectors.Dynamic;

namespace SWAV.Core.Tests.Detectors;

public sealed class MemoryDumperTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("swav-mem-test-").FullName;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    [Fact]
    public void Is_unavailable_when_no_acquisition_tool_is_present()
    {
        var toolsDir = Path.Combine(_dir, "winpmem");
        Directory.CreateDirectory(toolsDir);   // present but empty — no known build

        var dumper = new MemoryDumper(_dir, toolsDir);

        Assert.False(dumper.IsAvailable);
    }

    [Fact]
    public void Is_available_when_a_known_build_is_present()
    {
        var toolsDir = Path.Combine(_dir, "winpmem");
        Directory.CreateDirectory(toolsDir);
        File.WriteAllBytes(Path.Combine(toolsDir, "winpmem64.exe"), [0x4D, 0x5A]);   // any file suffices for presence

        var dumper = new MemoryDumper(_dir, toolsDir);

        Assert.True(dumper.IsAvailable);
    }

    [Fact]
    public async Task Dump_returns_null_without_capturing_when_no_tool_is_present()
    {
        var toolsDir = Path.Combine(_dir, "winpmem");
        Directory.CreateDirectory(toolsDir);

        var dumper = new MemoryDumper(_dir, toolsDir);

        Assert.Null(await dumper.DumpAsync());
        Assert.False(File.Exists(Path.Combine(_dir, MemoryDumper.DumpFileName)));
    }
}
