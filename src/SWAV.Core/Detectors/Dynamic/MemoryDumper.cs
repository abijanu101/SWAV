using System.Diagnostics;

namespace SWAV.Core.Detectors.Dynamic;

/// <summary>
/// Guest-side memory capture. Runs WinPmem to acquire a full physical-RAM image into the (host-readable) work
/// directory; the host then analyses it with Volatility (see <c>MemoryAnalyzer</c>). Unlike the Sysmon subtree export,
/// a RAM image is system-wide and cannot be scoped to one process, so it is captured <em>once per boot</em> at the end
/// of the run — for a single-sample run that is that sample's final state; for a batch it is a whole-system snapshot.
/// WinPmem self-loads a kernel driver, which may or may not be permitted inside the locked-down sandbox; a failure
/// here just means "no memory evidence" and the stage is skipped (see docs/wsb.md). Capture is slow (a multi-GB
/// write), so the runtime heart-beats throughout.
/// </summary>
public sealed class MemoryDumper(string workDirectory, string winpmemExePath, Action<string>? log = null)
{
    /// <summary>The raw memory-image file name shipped to the host (one per boot).</summary>
    public const string DumpFileName = "memory.raw";

    /// <summary>True when the WinPmem acquisition tool is present — otherwise the memory stage is skipped.</summary>
    public bool IsAvailable => File.Exists(winpmemExePath);

    /// <summary>Acquire physical memory to <see cref="DumpFileName"/> in the work dir. Returns the path, or null on
    /// any failure (driver blocked, no output) — the caller treats null as "no memory evidence".</summary>
    public async Task<string?> DumpAsync(CancellationToken cancellationToken = default)
    {
        if (!IsAvailable)
        {
            Log($"winpmem not found at {winpmemExePath} — skipping memory capture");
            return null;
        }

        Directory.CreateDirectory(workDirectory);
        var dump = Path.Combine(workDirectory, DumpFileName);
        if (File.Exists(dump)) File.Delete(dump);

        try
        {
            // winpmem_mini writes a raw image with the default acquisition method: `winpmem_mini_x64.exe <out.raw>`.
            // It reports progress and errors on stdout, so we surface its last line to see WHY a run failed.
            var run = await RunProcessAsync(winpmemExePath, [dump], cancellationToken);
            Log($"winpmem acquisition: exit={run.ExitCode}");
            if (run.ExitCode != 0)
                Log($"  winpmem said: {run.LastLine}");
        }
        catch (Exception ex)
        {
            Log($"capture failed ({ex.GetType().Name}: {ex.Message})");
            return null;
        }

        if (!File.Exists(dump) || new FileInfo(dump).Length == 0)
        {
            Log("winpmem produced no image");
            return null;
        }

        Log($"captured RAM image -> {Path.GetFileName(dump)} ({new FileInfo(dump).Length / (1024 * 1024)} MB)");
        return dump;
    }

    private async Task<ProcessOutcome> RunProcessAsync(string fileName, string[] arguments, CancellationToken ct)
    {
        var psi = new ProcessStartInfo(fileName)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        foreach (var arg in arguments) psi.ArgumentList.Add(arg);

        using var process = Process.Start(psi)
            ?? throw new InvalidOperationException($"could not start {Path.GetFileName(fileName)}");

        // winpmem reports its progress and errors on stdout, so capture both streams and surface the last useful line.
        var stdout = process.StandardOutput.ReadToEndAsync(ct);
        var stderr = process.StandardError.ReadToEndAsync(ct);
        await process.WaitForExitAsync(ct);
        var combined = ((await stdout) + "\n" + (await stderr)).Trim();
        var lines = combined.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        return new ProcessOutcome(process.ExitCode, lines.Length > 0 ? lines[^1] : "(no output)");
    }

    private readonly record struct ProcessOutcome(int ExitCode, string LastLine);

    private void Log(string message) => log?.Invoke($"[memory] {message}");
}
