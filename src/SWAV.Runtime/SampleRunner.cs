using System.Diagnostics;

namespace SWAV.Runtime;

/// <summary>
/// Runs the sample inside the sandbox. The sample arrives on a read-only mapped folder (see docs/wsb.md), so this
/// first copies it to a writable local directory — malware routinely writes beside its own image, and launching from
/// a read-only share is unreliable — then starts it and tracks the process so the dynamic detectors can observe it by
/// PID and teardown can kill it. Synchronous: one process, no concurrency here.
/// </summary>
public sealed class SampleRunner(Action<string>? log = null) : IDisposable
{
    private Process? _process;
    private string? _workDir;

    /// <summary>The launched sample's PID, or null if it never started.</summary>
    public int? ProcessId => _process?.Id;

    /// <summary>True once the sample process has exited (or was never launched).</summary>
    public bool HasExited => _process?.HasExited ?? true;

    /// <summary>Copy the sample out of the (read-only) source into a writable directory and return the new path.
    /// Pure of process launch so it can be tested without executing anything.</summary>
    public static string Stage(string sampleSourcePath, string workDirectory)
    {
        Directory.CreateDirectory(workDirectory);
        var destination = Path.Combine(workDirectory, Path.GetFileName(sampleSourcePath));
        File.Copy(sampleSourcePath, destination, overwrite: true);
        return destination;
    }

    /// <summary>
    /// Stage the sample to a fresh writable work directory and launch it. Returns the PID, or null if it could not be
    /// started (e.g. a non-executable sample such as a raw EICAR text file, or — in the vanilla sandbox — a managed
    /// executable with no .NET present). A null return is not fatal: the caller keeps reporting liveness.
    /// </summary>
    public int? Launch(string sampleSourcePath)
    {
        _workDir = Path.Combine(Path.GetTempPath(), "swav-run-" + Guid.NewGuid().ToString("N")[..8]);
        var local = Stage(sampleSourcePath, _workDir);

        try
        {
            _process = Process.Start(new ProcessStartInfo
            {
                FileName = local,
                WorkingDirectory = _workDir,
                UseShellExecute = false,
                CreateNoWindow = true,
            });
            log?.Invoke($"launched sample pid={_process?.Id} from {local}");
            return _process?.Id;
        }
        catch (Exception ex)
        {
            log?.Invoke($"could not launch sample ({Path.GetFileName(local)}): {ex.Message}");
            return null;
        }
    }

    /// <summary>Block until the sample exits or the budget elapses; returns true if it exited on its own.</summary>
    public bool WaitForExit(TimeSpan budget)
        => _process?.WaitForExit((int)budget.TotalMilliseconds) ?? true;

    public void Dispose()
    {
        try
        {
            if (_process is { HasExited: false })
                _process.Kill(entireProcessTree: true);
        }
        catch { /* already gone */ }
        _process?.Dispose();

        try
        {
            if (_workDir is not null && Directory.Exists(_workDir))
                Directory.Delete(_workDir, recursive: true);
        }
        catch { /* best effort — the VM is disposable anyway */ }
    }
}
