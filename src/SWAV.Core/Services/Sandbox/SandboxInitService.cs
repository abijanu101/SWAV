using System.Diagnostics;
using System.Xml.Linq;
using SWAV.Core.Models;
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
    public SandboxSession Launch(Sample sample, CancellationToken cancellationToken = default)
    {
        var plan = PrepareLaunch(sample);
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
    /// in, write <c>boot.cmd</c> and a writable diag folder, and write the <c>.wsb</c>. Separated out so a test can
    /// verify the generated artifacts without launching a sandbox.
    /// </summary>
    public SandboxLaunchPlan PrepareLaunch(Sample sample)
    {
        var staging = Directory.CreateTempSubdirectory("swav_wsb_").FullName;

        var sampleDir = Path.Combine(staging, "sample");
        Directory.CreateDirectory(sampleDir);
        var sampleName = Path.GetFileName(sample.Path);
        File.Copy(sample.Path, Path.Combine(sampleDir, sampleName));

        var controlDir = Path.Combine(staging, "control");
        Directory.CreateDirectory(controlDir);
        File.WriteAllText(Path.Combine(controlDir, "boot.cmd"), BuildBootScript(sampleName));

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

    /// <summary>Pure: the one command WSB runs at logon — launch the runtime, passing the mapped sample path. The
    /// runtime discovers the host (its default gateway) itself and uses the shared protocol port.</summary>
    public static string BuildBootScript(string sampleFileName) =>
        $"""
        @echo off
        start "" "{SandboxPaths.Runtime}\{SandboxPaths.RuntimeExe}" "{SandboxPaths.Sample}\{sampleFileName}"
        """;
}

/// <summary>One mapped folder in a <c>.wsb</c> configuration.</summary>
public readonly record struct FolderMapping(string HostFolder, string SandboxFolder, bool ReadOnly);

/// <summary>The artifacts <see cref="SandboxInitService.PrepareLaunch"/> produced, ready to launch.</summary>
public readonly record struct SandboxLaunchPlan(string WsbPath, string StagingDirectory);
