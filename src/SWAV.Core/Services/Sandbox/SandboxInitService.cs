using System.Diagnostics;
using System.Xml.Linq;
using SWAV.Core.Network;

namespace SWAV.Core.Services.Sandbox;

/// <summary>
/// Builds a <c>.wsb</c> for one sample and launches Windows Sandbox. The sandbox is controlled entirely through the
/// config file and <c>WindowsSandbox.exe</c> — there is no API (see docs/wsb.md) — so this stages everything the VM
/// needs into mapped folders and a generated <c>boot.cmd</c>, then starts the launcher and hands back a
/// <see cref="SandboxSession"/> for teardown. The generation is split into pure static helpers so it is testable
/// without ever launching a VM.
/// </summary>
public sealed class SandboxInitService(string runtimeDirectory, string toolsDirectory, int memoryMb = 4096)
    : ISandboxInitService
{
    public SandboxSession Launch(IReadOnlyList<string> sampleExePaths, CancellationToken cancellationToken = default)
    {
        var plan = PrepareLaunch(sampleExePaths);
        var launcher = Process.Start(new ProcessStartInfo
        {
            FileName = "WindowsSandbox.exe",
            Arguments = $"\"{plan.WsbPath}\"",
            UseShellExecute = true,   // activate the packaged app via the System32 stub
        });
        return new SandboxSession(launcher, plan.StagingDirectory);
    }

    /// <summary>
    /// Everything <see cref="Launch"/> does except starting the process: create a staging directory, copy the sample
    /// executables in, write <c>boot.cmd</c> and a writable diag folder, and write the <c>.wsb</c>. Separated out so a
    /// test can verify the generated artifacts without launching a sandbox.
    /// </summary>
    public SandboxLaunchPlan PrepareLaunch(IReadOnlyList<string> sampleExePaths)
    {
        var staging = Directory.CreateTempSubdirectory("swav_wsb_").FullName;

        var sampleDir = Path.Combine(staging, "sample");
        Directory.CreateDirectory(sampleDir);
        foreach (var exe in sampleExePaths)
            File.Copy(exe, Path.Combine(sampleDir, Path.GetFileName(exe)));

        var controlDir = Path.Combine(staging, "control");
        Directory.CreateDirectory(controlDir);
        File.WriteAllText(Path.Combine(controlDir, "boot.cmd"), BuildBootScript());

        // Writable: the runtime drops its diagnostic log here, which the host reads back after the run.
        var diagDir = Path.Combine(staging, "diag");
        Directory.CreateDirectory(diagDir);

        // Only map folders that actually exist on the host — WSB refuses to start on a missing HostFolder. (The
        // runtime/tools dirs may be absent until SWAV.Runtime is published; see docs/wsb.md.)
        var mappings = new List<FolderMapping>();
        void MapIfPresent(string host, string sandbox, bool readOnly)
        {
            if (!string.IsNullOrEmpty(host) && Directory.Exists(host))
                mappings.Add(new FolderMapping(Path.GetFullPath(host), sandbox, readOnly));
        }
        MapIfPresent(runtimeDirectory, SandboxPaths.Runtime, readOnly: true);
        MapIfPresent(toolsDirectory, SandboxPaths.Tools, readOnly: true);
        mappings.Add(new FolderMapping(sampleDir, SandboxPaths.Sample, ReadOnly: true));
        mappings.Add(new FolderMapping(controlDir, SandboxPaths.Control, ReadOnly: true));
        mappings.Add(new FolderMapping(diagDir, SandboxPaths.Out, ReadOnly: false));

        var wsbPath = Path.Combine(staging, "sandbox.wsb");
        File.WriteAllText(wsbPath, BuildWsbConfig(mappings, memoryMb));

        return new SandboxLaunchPlan(wsbPath, staging);
    }

    /// <summary>Pure: render a <c>.wsb</c> XML document from the folder mappings. Uses XElement so paths are escaped.</summary>
    public static string BuildWsbConfig(IReadOnlyList<FolderMapping> mappings, int memoryMb)
    {
        var mapped = new XElement("MappedFolders",
            mappings.Select(m => new XElement("MappedFolder",
                new XElement("HostFolder", m.HostFolder),
                new XElement("SandboxFolder", m.SandboxFolder),
                new XElement("ReadOnly", m.ReadOnly ? "true" : "false"))));

        var config = new XElement("Configuration",
            new XElement("VGpu", "Disable"),
            new XElement("Networking", "Enable"),                     // required: the guest→host heartbeat channel
            new XElement("MemoryInMB", memoryMb.ToString()),
            new XElement("AudioInput", "Disable"),
            new XElement("VideoInput", "Disable"),
            new XElement("ProtectedClient", "Enable"),
            new XElement("ClipboardRedirection", "Disable"),
            new XElement("PrinterRedirection", "Disable"),
            mapped,
            new XElement("LogonCommand",
                new XElement("Command", $"cmd.exe /c \"{SandboxPaths.Control}\\boot.cmd\"")));

        return config.ToString();
    }

    /// <summary>Pure: the commands WSB runs at logon — install Sysmon (if the tools folder is mapped) so there is an
    /// event log to scan, then launch the runtime. Sysmon install is synchronous, so it is capturing before the runtime
    /// starts any sample; the runtime enumerates the mapped sample folder itself and discovers the host (its default
    /// gateway) on its own. See docs/wsb.md.</summary>
    public static string BuildBootScript() =>
        $"""
        @echo off
        if exist "{SandboxPaths.Tools}\sysmon\Sysmon64.exe" "{SandboxPaths.Tools}\sysmon\Sysmon64.exe" -accepteula -i "{SandboxPaths.Tools}\sysmon-config.xml"
        start "" "{SandboxPaths.Runtime}\{SandboxPaths.RuntimeExe}"
        """;
}

/// <summary>One mapped folder in a <c>.wsb</c> configuration.</summary>
public readonly record struct FolderMapping(string HostFolder, string SandboxFolder, bool ReadOnly);

/// <summary>The artifacts <see cref="SandboxInitService.PrepareLaunch"/> produced, ready to launch.</summary>
public readonly record struct SandboxLaunchPlan(string WsbPath, string StagingDirectory);
