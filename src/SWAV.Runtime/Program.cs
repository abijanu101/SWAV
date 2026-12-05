using SWAV.Core.Detectors.Dynamic;
using SWAV.Core.Network;
using SWAV.Runtime;

// SWAV Runtime (STUB): boots inside the sandbox via boot.cmd, dials the host (its default gateway — see docs/wsb.md),
// and streams Ready/Heartbeat*3/Done. Writes a log to the mapped diag folder because the sandbox console is not
// visible from the host; the host reads that log back after the run.
// args[0], if present, is the mapped sample path — ignored by the stub (no real detection yet).

var logPath = Path.Combine(SandboxPaths.Out, SandboxPaths.RuntimeLog);

void Log(string message)
{
    try
    {
        Directory.CreateDirectory(SandboxPaths.Out);
        File.AppendAllText(logPath, $"{DateTime.Now:HH:mm:ss.fff}  {message}{Environment.NewLine}");
    }
    catch { /* diag folder may be absent when run outside a sandbox — ignore */ }
}

try
{
    var host = GatewayLocator.FindDefaultGateway();
    Log($"default gateway (host): {host ?? "(none found)"}");
    if (host is null)
    {
        Log("no default gateway found; cannot reach host. Aborting.");
        return 1;
    }

    // Run every sample staged into the mapped sample folder (one per file). A single-sample run is a folder of one;
    // a batch is a folder of many — same loop, one boot. The host correlates each by file stem.
    var samplePaths = Directory.Exists(SandboxPaths.Sample)
        ? Directory.GetFiles(SandboxPaths.Sample, "*.exe").OrderBy(p => p).ToArray()
        : [];
    Log($"samples staged: {samplePaths.Length}");

    // Capture the Sysmon subtree log for the host when Sysmon is installed; the host runs Hayabusa on it.
    var sysmonInstalled = File.Exists(Path.Combine(SandboxPaths.Tools, "sysmon", "Sysmon64.exe"));
    var exporter = sysmonInstalled ? new SysmonScopeExporter(SandboxPaths.Out, Log) : null;
    Log($"behavior capture: {(exporter is null ? "off (Sysmon not mapped)" : "Sysmon subtree export")}");

    // Capture a full RAM image at the end of the run when an acquisition tool is mapped; the host runs Volatility on
    // it. The dumper tries each known WinPmem build (driver-signature policy decides which, if any, loads in WSB).
    var winpmemDir = Path.Combine(SandboxPaths.Tools, "winpmem");
    var dumper = new MemoryDumper(SandboxPaths.Out, winpmemDir, Log);
    Log($"memory capture: {(dumper.IsAvailable ? "full RAM image (WinPmem)" : "off (no acquisition tool mapped)")}");

    using var channel = new TcpSandboxChannel(host, SandboxProtocol.DefaultPort);
    await new SwavRuntime(channel, Log, exporter, dumper).RunAsync(samplePaths);
    Log("runtime finished cleanly");
    return 0;
}
catch (Exception ex)
{
    Log($"FATAL: {ex}");
    return 1;
}
