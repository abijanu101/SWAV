using System.Xml.Linq;
using SWAV.Core.Network;
using SWAV.Core.Services.Sandbox;

namespace SWAV.Core.Tests.Services;

public sealed class SandboxInitServiceTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("swav-wsb-test-").FullName;
    private readonly List<string> _toClean = [];

    public void Dispose()
    {
        Directory.Delete(_dir, recursive: true);
        foreach (var d in _toClean)
            if (Directory.Exists(d)) Directory.Delete(d, recursive: true);
    }

    [Fact]
    public void Boot_script_installs_sysmon_then_launches_the_runtime()
    {
        // The runtime takes no sample argument — it enumerates the mapped sample folder itself (one run per file).
        var script = SandboxInitService.BuildBootScript();

        Assert.Contains($@"{SandboxPaths.Runtime}\{SandboxPaths.RuntimeExe}", script);
        // Sysmon is installed (guarded by `if exist`) before the runtime so it is capturing when the sample runs.
        Assert.Contains($@"{SandboxPaths.Tools}\sysmon\Sysmon64.exe", script);
        Assert.Contains("-accepteula -i", script);
    }

    [Fact]
    public void Wsb_config_is_valid_xml_with_the_required_settings()
    {
        var mappings = new List<FolderMapping>
        {
            new(@"C:\host\runtime", SandboxPaths.Runtime, ReadOnly: true),
            new(@"C:\host\sample", SandboxPaths.Sample, ReadOnly: true),
        };

        var doc = XDocument.Parse(SandboxInitService.BuildWsbConfig(mappings, memoryMb: 4096));
        var root = doc.Root!;

        Assert.Equal("Configuration", root.Name.LocalName);
        Assert.Equal("Enable", (string)root.Element("Networking")!);     // the heartbeat channel needs networking
        Assert.Equal("4096", (string)root.Element("MemoryInMB")!);
        Assert.Equal("Disable", (string)root.Element("VGpu")!);

        var folders = root.Element("MappedFolders")!.Elements("MappedFolder").ToList();
        Assert.Equal(2, folders.Count);
        Assert.All(folders, f => Assert.Equal("true", (string)f.Element("ReadOnly")!));

        var logon = (string)root.Element("LogonCommand")!.Element("Command")!;
        Assert.Contains(@"control\boot.cmd", logon);
    }

    [Fact]
    public void Wsb_config_escapes_special_characters_in_paths()
    {
        var mappings = new List<FolderMapping> { new(@"C:\a & b\runtime", SandboxPaths.Runtime, true) };

        var xml = SandboxInitService.BuildWsbConfig(mappings, 2048);

        Assert.Contains("&amp;", xml);                                    // raw '&' would be invalid XML
        var host = (string)XDocument.Parse(xml).Descendants("HostFolder").First();
        Assert.Equal(@"C:\a & b\runtime", host);                         // and it round-trips back
    }

    [Fact]
    public void Prepare_launch_stages_the_samples_and_writes_the_artifacts()
    {
        var sampleA = Path.Combine(_dir, "sxpacked_01.exe");
        var sampleB = Path.Combine(_dir, "benign_02.exe");
        File.WriteAllBytes(sampleA, [1, 2, 3, 4]);
        File.WriteAllBytes(sampleB, [5, 6, 7, 8]);

        // runtime/tools dirs intentionally absent -> they should be skipped, not crash.
        var service = new SandboxInitService(
            runtimeDirectory: Path.Combine(_dir, "nonexistent-runtime"),
            toolsDirectory: Path.Combine(_dir, "nonexistent-tools"));

        var plan = service.PrepareLaunch([sampleA, sampleB]);
        _toClean.Add(plan.StagingDirectory);

        // every sample copied in (a batch is just a folder of many)
        Assert.True(File.Exists(Path.Combine(plan.StagingDirectory, "sample", "sxpacked_01.exe")));
        Assert.True(File.Exists(Path.Combine(plan.StagingDirectory, "sample", "benign_02.exe")));
        // boot.cmd written (the runtime enumerates the sample folder, so no sample name appears here)
        Assert.True(File.Exists(Path.Combine(plan.StagingDirectory, "control", "boot.cmd")));
        // .wsb written and valid; maps exactly the three present dirs (sample + control + diag), runtime/tools skipped
        Assert.True(File.Exists(plan.WsbPath));
        var folders = XDocument.Load(plan.WsbPath).Descendants("MappedFolder").ToList();
        Assert.Equal(3, folders.Count);
        var sandboxPaths = folders.Select(f => (string)f.Element("SandboxFolder")!).ToList();
        Assert.Contains(SandboxPaths.Sample, sandboxPaths);
        Assert.Contains(SandboxPaths.Control, sandboxPaths);
        Assert.Contains(SandboxPaths.Out, sandboxPaths);
        Assert.DoesNotContain(SandboxPaths.Runtime, sandboxPaths);

        // the diag folder must be writable so the runtime can drop its log; everything else read-only
        var diag = folders.Single(f => (string)f.Element("SandboxFolder")! == SandboxPaths.Out);
        Assert.Equal("false", (string)diag.Element("ReadOnly")!);
    }
}
