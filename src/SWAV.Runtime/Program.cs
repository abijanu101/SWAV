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

    var samplePath = args.Length > 0 ? args[0] : null;
    Log($"sample: {samplePath ?? "(none passed)"}");

    using var channel = new TcpSandboxChannel(host, SandboxProtocol.DefaultPort);
    await new SwavRuntime(channel, Log).RunAsync(samplePath);
    Log("runtime finished cleanly");
    return 0;
}
catch (Exception ex)
{
    Log($"FATAL: {ex}");
    return 1;
}
