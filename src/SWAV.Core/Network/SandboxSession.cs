using System.Diagnostics;

namespace SWAV.Core.Network;

/// <summary>
/// A handle to a launched Windows Sandbox. Disposing it terminates the VM and cleans up the run's staging directory —
/// the host always tears the sandbox down (on an early-exit verdict, on completion, or on a dead/timed-out runtime).
/// Synchronous, like the rest of the host-side dynamic code.
/// </summary>
public sealed class SandboxSession : IDisposable
{
    // The host-side processes that make up a running sandbox. Windows Sandbox is single-instance, so killing these by
    // name is unambiguous; the Hyper-V VM processes (vmmem*/vmwp) are then reaped by the compute service. The System32
    // WindowsSandbox.exe launcher usually exits right after activating the packaged app, so the launcher handle alone
    // is not enough to tear the VM down — hence the by-name kill. (Validated against a live sandbox; see docs/wsb.md.)
    private static readonly string[] SandboxProcessNames =
        ["WindowsSandboxClient", "WindowsSandboxServer", "WindowsSandboxRemoteSession"];

    private readonly Process? _launcher;
    private readonly string? _stagingDirectory;
    private bool _disposed;

    internal SandboxSession(Process? launcher, string? stagingDirectory)
    {
        _launcher = launcher;
        _stagingDirectory = stagingDirectory;
    }

    /// <summary>Host-side staging directory for this run (sample, boot.cmd, .wsb, and the writable diag folder the
    /// runtime logs to). Null if the session was created without one.</summary>
    public string? StagingDirectory => _stagingDirectory;

    public void Dispose()
    {
        if (_disposed)
            return;
        _disposed = true;

        TerminateSandbox();

        if (_stagingDirectory is not null && Directory.Exists(_stagingDirectory))
        {
            try { Directory.Delete(_stagingDirectory, recursive: true); }
            catch { /* best effort — the VM is gone, a leftover temp dir is harmless */ }
        }
    }

    private void TerminateSandbox()
    {
        foreach (var name in SandboxProcessNames)
        {
            foreach (var proc in Process.GetProcessesByName(name))
            {
                try
                {
                    proc.Kill(entireProcessTree: true);
                    proc.WaitForExit(5000);
                }
                catch { /* already gone, or access denied — move on */ }
                finally { proc.Dispose(); }
            }
        }

        if (_launcher is not null)
        {
            try { if (!_launcher.HasExited) _launcher.Kill(entireProcessTree: true); }
            catch { /* launcher already exited */ }
            finally { _launcher.Dispose(); }
        }
    }
}
