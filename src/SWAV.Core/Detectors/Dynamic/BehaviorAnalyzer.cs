using System.Diagnostics;

namespace SWAV.Core.Detectors.Dynamic;

/// <summary>
/// Host-side behavioral analysis. Runs Hayabusa against the scoped Sysmon <c>.evtx</c> the guest shipped back, using
/// only the Sysmon Sigma rules, and turns the detections into a score via <see cref="BehaviorScoring"/>. This runs on
/// the host — not in the resource-constrained VM — so Hayabusa's heavy rule-compilation cost is paid on fast hardware;
/// batch evaluation (one run over many samples' logs) will amortise it further. Synchronous: the host stage is a
/// single sequential step.
/// </summary>
public sealed class BehaviorAnalyzer(string hayabusaDirectory, Action<string>? log = null)
{
    private string Exe => Path.Combine(hayabusaDirectory, "hayabusa.exe");
    private string SysmonRules => Path.Combine(hayabusaDirectory, "rules", "sigma", "sysmon");

    /// <summary>True when Hayabusa is present on the host — otherwise the dynamic stage skips behavioral analysis.</summary>
    public bool IsAvailable => File.Exists(Exe);

    /// <summary>Run Hayabusa on the scoped log and return the behavior score (baseline on any failure/empty output).</summary>
    public double Analyze(string scopedEvtxPath)
    {
        try
        {
            if (!IsAvailable) { Log($"hayabusa.exe not found at {Exe} — baseline"); return BehaviorScoring.NoDetections; }

            var workDir = Path.GetDirectoryName(scopedEvtxPath)!;
            var jsonl = Path.Combine(workDir, "hayabusa.jsonl");
            if (File.Exists(jsonl)) File.Delete(jsonl);

            RunToExit(Exe, [.. HayabusaArgs(scopedEvtxPath, jsonl)], hayabusaDirectory);
            if (!File.Exists(jsonl)) { Log("hayabusa produced no output — baseline"); return BehaviorScoring.NoDetections; }

            var levels = HayabusaOutput.ReadLevels(File.ReadAllText(jsonl));
            var score = BehaviorScoring.Score(levels);
            Log($"{levels.Count} Sigma detection(s) -> behavior score {score:F2}");
            return score;
        }
        catch (Exception ex)
        {
            Log($"analysis failed ({ex.GetType().Name}: {ex.Message}) — baseline");
            return BehaviorScoring.NoDetections;
        }
    }

    // Scan one .evtx with only the Sysmon rules (the ~2400 'builtin' rules target channels we never collect, so
    // loading them is pure overhead). cwd = the hayabusa folder so its bundled config/ resolves.
    private IEnumerable<string> HayabusaArgs(string evtx, string jsonl)
    {
        string[] baseArgs = ["dfir-timeline", "-f", evtx, "-o", jsonl, "-t", "jsonl", "-w", "--no-color"];
        return Directory.Exists(SysmonRules) ? [.. baseArgs, "-r", SysmonRules] : baseArgs;
    }

    private void RunToExit(string fileName, string[] arguments, string? cwd)
    {
        var psi = new ProcessStartInfo(fileName)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        if (cwd is not null) psi.WorkingDirectory = cwd;
        foreach (var arg in arguments) psi.ArgumentList.Add(arg);

        using var process = Process.Start(psi)
            ?? throw new InvalidOperationException($"could not start {Path.GetFileName(fileName)}");

        // Drain pipes so the child never blocks on a full buffer, then wait.
        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();
        process.WaitForExit();
        var err = stderr.GetAwaiter().GetResult().Trim();
        _ = stdout.GetAwaiter().GetResult();
        Log($"{Path.GetFileName(fileName)} exit={process.ExitCode}");
        if (process.ExitCode != 0 && err.Length > 0)
            Log($"  {Path.GetFileName(fileName)} stderr: {err.Split('\n', StringSplitOptions.RemoveEmptyEntries)[^1].Trim()}");
    }

    private void Log(string message) => log?.Invoke($"[behavior] {message}");
}
