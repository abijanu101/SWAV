namespace SWAV.Core.Network;

/// <summary>
/// Fixed guest-side (in-sandbox) paths, shared by the host (which maps host folders onto them in the <c>.wsb</c>) and
/// the runtime (which reads/writes them). The sandbox user is always <c>WDAGUtilityAccount</c> (see docs/wsb.md).
/// </summary>
public static class SandboxPaths
{
    public const string Desktop = @"C:\Users\WDAGUtilityAccount\Desktop";

    /// <summary>The published SWAV.Runtime (mapped read-only).</summary>
    public const string Runtime = Desktop + @"\runtime";

    /// <summary>Analysis tools — Sysmon, WinPmem, etc. (mapped read-only).</summary>
    public const string Tools = Desktop + @"\tools";

    /// <summary>The sample under analysis (mapped read-only).</summary>
    public const string Sample = Desktop + @"\sample";

    /// <summary>Generated control scripts, e.g. boot.cmd (mapped read-only).</summary>
    public const string Control = Desktop + @"\control";

    /// <summary>Writable scratch the runtime writes diagnostics to, readable by the host after the run.</summary>
    public const string Out = Desktop + @"\diag";

    /// <summary>File name of the published runtime executable.</summary>
    public const string RuntimeExe = "SWAV.Runtime.exe";

    /// <summary>The runtime's diagnostic log (under <see cref="Out"/>).</summary>
    public const string RuntimeLog = "swav-runtime.log";
}
