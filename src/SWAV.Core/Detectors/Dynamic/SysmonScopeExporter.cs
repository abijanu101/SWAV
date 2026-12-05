using System.Diagnostics;

namespace SWAV.Core.Detectors.Dynamic;

/// <summary>
/// Guest-side behavioral capture. Builds the sample's process subtree from Sysmon process-create (EID 1)
/// <c>ProcessGuid</c>/<c>ParentProcessGuid</c> links and exports just that subtree to a standalone <c>.evtx</c> in the
/// (host-readable) work directory. The host then runs Hayabusa on it — the heavy Sigma scan deliberately does NOT run
/// in the resource-constrained VM (see docs/wsb.md). Scoping stays in-guest because it needs the live event log and the
/// sample PID; it is quick (seconds). Failures return null; the caller treats that as "no behavioral evidence".
/// </summary>
public sealed class SysmonScopeExporter(string workDirectory, Action<string>? log = null)
{
    /// <summary>The scoped-export file name for a given sample, derived from its stem (one per sample in a batch).</summary>
    public static string ScopedLogFileName(string sampleStem) => $"{sampleStem}.evtx";

    public async Task<string?> ExportAsync(int rootPid, string outputFileName, CancellationToken cancellationToken = default)
    {
        Directory.CreateDirectory(workDirectory);
        var scoped = Path.Combine(workDirectory, outputFileName);
        var script = Path.Combine(workDirectory, "scope-subtree.ps1");
        if (File.Exists(scoped)) File.Delete(scoped);

        try
        {
            await File.WriteAllTextAsync(script, ScopeScript, cancellationToken);
            await RunProcessAsync("powershell",
                ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", script,
                 "-RootPid", rootPid.ToString(), "-OutEvtx", scoped],
                cancellationToken);
        }
        catch (Exception ex)
        {
            Log($"export failed ({ex.GetType().Name}: {ex.Message})");
            return null;
        }

        if (!File.Exists(scoped))
        {
            Log("no scoped Sysmon events (Sysmon off, or sample not in log)");
            return null;
        }

        Log($"exported sample subtree -> {Path.GetFileName(scoped)}");
        return scoped;
    }

    private async Task RunProcessAsync(string fileName, string[] arguments, CancellationToken ct)
    {
        var psi = new ProcessStartInfo(fileName)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (var arg in arguments) psi.ArgumentList.Add(arg);

        using var process = Process.Start(psi)
            ?? throw new InvalidOperationException($"could not start {Path.GetFileName(fileName)}");

        var stdout = process.StandardOutput.ReadToEndAsync(ct);
        var stderr = process.StandardError.ReadToEndAsync(ct);
        await process.WaitForExitAsync(ct);
        var err = (await stderr).Trim();

        Log($"{Path.GetFileName(fileName)} exit={process.ExitCode}");
        if (process.ExitCode != 0 && err.Length > 0)
            Log($"  {Path.GetFileName(fileName)} stderr: {err.Split('\n', StringSplitOptions.RemoveEmptyEntries)[^1].Trim()}");
    }

    private void Log(string message) => log?.Invoke($"[behavior] {message}");

    // Builds the sample's process subtree from Sysmon EID 1 ProcessGuid/ParentProcessGuid links, then exports every
    // event emitted by a process in that subtree to a standalone .evtx via wevtutil's XPath filter. Exits 2 if the
    // sample PID never appears (nothing to analyse).
    private const string ScopeScript = """
        param([Parameter(Mandatory)][int]$RootPid, [Parameter(Mandatory)][string]$OutEvtx)
        $ErrorActionPreference = 'Stop'
        $log = 'Microsoft-Windows-Sysmon/Operational'

        $create = Get-WinEvent -FilterHashtable @{ LogName = $log; Id = 1 } -ErrorAction SilentlyContinue
        if (-not $create) { exit 2 }

        $parentOf  = @{}   # child ProcessGuid -> parent ProcessGuid
        $guidOfPid = @{}   # ProcessId -> ProcessGuid
        foreach ($e in $create) {
            $d = @{}
            foreach ($x in ([xml]$e.ToXml()).Event.EventData.Data) { $d[$x.Name] = $x.'#text' }
            $g = $d['ProcessGuid']
            if ($g) {
                $parentOf[$g]  = $d['ParentProcessGuid']
                $guidOfPid[[int]$d['ProcessId']] = $g
            }
        }

        $root = $guidOfPid[$RootPid]
        if (-not $root) { exit 2 }

        $subtree = New-Object 'System.Collections.Generic.HashSet[string]'
        [void]$subtree.Add($root)
        $changed = $true
        while ($changed) {
            $changed = $false
            foreach ($kv in $parentOf.GetEnumerator()) {
                if ($subtree.Contains($kv.Value) -and -not $subtree.Contains($kv.Key)) {
                    [void]$subtree.Add($kv.Key); $changed = $true
                }
            }
        }

        $clauses = ($subtree | ForEach-Object { "Data[@Name='ProcessGuid']='$_'" }) -join ' or '
        $xpath = "*[EventData[$clauses]]"
        & wevtutil epl $log $OutEvtx "/q:$xpath" /ow:true
        """;
}
