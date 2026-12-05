using System.Diagnostics;

namespace SWAV.Core.Detectors.Dynamic;

/// <summary>
/// Guest-side memory capture. Acquires a full physical-RAM image into the (host-readable) work directory; the host then
/// analyses it with Volatility (see <c>MemoryAnalyzer</c>). Unlike the Sysmon subtree export, a RAM image is
/// system-wide and cannot be scoped to one process, so it is captured <em>once per boot</em> at the end of the run —
/// for a single-sample run that is that sample's final state; for a batch it is a whole-system snapshot.
/// <para>
/// Every acquisition tool here loads a kernel driver, and Windows Sandbox enforces driver-signature policy (HVCI/DSE):
/// an old cross-signed driver will not load, a current WHQL/attestation-signed one will. So we try the known WinPmem
/// builds in turn — newest driver first — and take the first that produces an image. If none load, the stage is just
/// skipped ("no memory evidence"); see docs/wsb.md. Capture is slow (a multi-GB write), so the runtime heart-beats
/// throughout.
/// </para>
/// </summary>
public sealed class MemoryDumper(string workDirectory, string winpmemDirectory, Action<string>? log = null)
{
    /// <summary>The raw memory-image file name shipped to the host (one per boot).</summary>
    public const string DumpFileName = "memory.raw";

    /// <summary>Known acquisition builds, newest/most-likely-to-load driver first. Each builds its own CLI for the
    /// output path: the classic WinPmem takes <c>[method] &lt;out&gt;</c>, the Go build takes <c>acquire &lt;out&gt;</c>.</summary>
    private static readonly AcquireTool[] Tools =
    [
        // go-winpmem's driver is the one proven to load in Windows Sandbox (signature policy blocks the others), so it
        // is tried first; the classic builds remain as fallbacks for environments where they do load.
        new("go-winpmem-signed.exe", "go-winpmem (signed)", path => ["acquire", path]),
        new("winpmem64.exe", "4.0.1 (2024) / PTE", path => [path]),
        new("winpmem64.exe", "4.0.1 (2024) / \\Device\\PhysicalMemory", path => ["-1", path]),
        new("winpmem_mini_x64.exe", "2.0.1 (2020, cross-signed)", path => [path]),
    ];

    /// <summary>True when at least one acquisition build is present — otherwise the memory stage is skipped.</summary>
    public bool IsAvailable => Tools.Any(t => File.Exists(Path.Combine(winpmemDirectory, t.FileName)));

    /// <summary>Acquire physical memory to <see cref="DumpFileName"/> in the work dir, trying each present build until
    /// one yields an image. Returns the path, or null if none load — the caller treats null as "no memory evidence".</summary>
    public async Task<string?> DumpAsync(CancellationToken cancellationToken = default)
    {
        if (!IsAvailable)
        {
            Log($"no acquisition tool found under {winpmemDirectory} — skipping memory capture");
            return null;
        }

        Directory.CreateDirectory(workDirectory);
        var dump = Path.Combine(workDirectory, DumpFileName);

        foreach (var tool in Tools)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var exe = Path.Combine(winpmemDirectory, tool.FileName);
            if (!File.Exists(exe)) continue;
            if (File.Exists(dump)) File.Delete(dump);

            ProcessOutcome run;
            try
            {
                run = await RunProcessAsync(exe, tool.BuildArgs(dump), cancellationToken);
            }
            catch (Exception ex)
            {
                Log($"{tool.Label}: could not run ({ex.GetType().Name}: {ex.Message})");
                continue;
            }

            if (run.ExitCode == 0 && File.Exists(dump) && new FileInfo(dump).Length > 0)
            {
                Log($"captured RAM image via {tool.Label} -> {Path.GetFileName(dump)} ({new FileInfo(dump).Length / (1024 * 1024)} MB)");
                return dump;
            }

            Log($"{tool.Label}: exit={run.ExitCode}, no image. said: {run.ErrorTail}");
        }

        Log("no acquisition build loaded a driver in the sandbox");
        return null;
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

        var stdout = process.StandardOutput.ReadToEndAsync(ct);
        var stderr = process.StandardError.ReadToEndAsync(ct);
        await process.WaitForExitAsync(ct);
        var combined = ((await stdout) + "\n" + (await stderr)).Trim();
        return new ProcessOutcome(process.ExitCode, ErrorTailOf(combined));
    }

    // Keep the last few meaningful lines — drop the banner and the trailing cleanup noise so the real reason shows.
    private static string ErrorTailOf(string output)
    {
        string[] noise = ["Driver Unloaded.", "Driver Loaded.", "WinPmem64", "WinPmem32"];
        var lines = output
            .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(l => !noise.Any(n => l.StartsWith(n, StringComparison.OrdinalIgnoreCase)))
            .ToArray();
        return lines.Length == 0 ? "(no output)" : string.Join(" | ", lines[Math.Max(0, lines.Length - 3)..]);
    }

    private void Log(string message) => log?.Invoke($"[memory] {message}");

    private readonly record struct AcquireTool(string FileName, string Label, Func<string, string[]> BuildArgs);

    private readonly record struct ProcessOutcome(int ExitCode, string ErrorTail);
}
