namespace SWAV.Core.Detectors.Dynamic;

/// <summary>Severity of a memory finding, normalised to the same five-level scale the behavior stage uses.</summary>
public enum MemoryFindingLevel
{
    Informational,
    Low,
    Medium,
    High,
    Critical,
}

/// <summary>One Volatility <c>windows.malfind</c> hit: a suspicious executable memory region and the process it lives in.
/// malfind only emits regions that are executable and not cleanly image-backed — the classic code-injection shape — so a
/// region is already a candidate; scoring just grades it and drops the ones that come from our own infrastructure.</summary>
public readonly record struct MemoryRegion(string Process, string Protection);

/// <summary>
/// Turns Volatility <c>windows.malfind</c> regions into a single Memory suspicion score in the open interval (0,1). Pure
/// and side-effect-free so it can be unit-tested without a memory image; the analyzer supplies the regions.
/// <para>
/// malfind on a vanilla Windows image is <em>dominated by benign noise</em> — a .NET or browser process's JIT emits
/// executable+writable (RWX) private memory, exactly like injected shellcode. On our own benign baseline (measured, and
/// cross-checked with an independent memory-forensics tool) every single region came from infrastructure: the self-contained .NET sensor
/// (SWAV.Runtime), WSB's Edge WebView, and Windows system processes. So scoring (a) ignores regions in infrastructure
/// processes and (b) weights by the region's <em>protection</em> — writable+executable (RWX) is the strongest signal. A
/// genuinely malicious, still-running sample shows its injected memory under its <em>own</em> process, which is not on
/// the infrastructure list.
/// </para>
/// </summary>
public static class MemoryScoring
{
    /// <summary>Score when nothing actionable was found — a low, non-zero baseline (benign is rarely provably 0).</summary>
    public const double NoFindings = 0.05;

    /// <summary>Per-level suspicion weight. Capped below 1.0 so <c>RiskScore.Evidence</c> (a logit) stays finite.</summary>
    public static double Weight(MemoryFindingLevel level) => level switch
    {
        MemoryFindingLevel.Critical => 0.95,
        MemoryFindingLevel.High => 0.85,
        MemoryFindingLevel.Medium => 0.60,
        MemoryFindingLevel.Low => 0.35,
        _ => 0.15,   // Informational
    };

    /// <summary>
    /// The Memory score is the weight of the single highest-severity region in a non-infrastructure process. Regions in
    /// infrastructure processes (our own harness and the vanilla WSB image) are dropped as noise. Nothing actionable ⇒
    /// the baseline. Robust to the region count varying run to run; explainable ("flagged: RWX code in sample.exe").
    /// </summary>
    public static double Score(IEnumerable<MemoryRegion> regions)
    {
        var best = NoFindings;
        foreach (var r in regions)
        {
            if (IsInfrastructureProcess(r.Process)) continue;
            best = Math.Max(best, Weight(LevelForProtection(r.Protection)));
        }
        return best;
    }

    /// <summary>
    /// Map a malfind region's protection to a level. malfind only reports executable regions, so every hit is at least
    /// Medium. Writable+executable (RWX / execute-writecopy) is the classic shellcode signal (High); execute-only /
    /// execute-read non-image memory is Medium; an unrecognised protection still came from malfind, so it is never
    /// silently zero (Medium).
    /// </summary>
    public static MemoryFindingLevel LevelForProtection(string protection) => protection.Trim().ToUpperInvariant() switch
    {
        "PAGE_EXECUTE_READWRITE" or "PAGE_EXECUTE_WRITECOPY" => MemoryFindingLevel.High,
        "PAGE_EXECUTE_READ" or "PAGE_EXECUTE" => MemoryFindingLevel.Medium,
        _ => MemoryFindingLevel.Medium,
    };

    /// <summary>
    /// Processes whose malfind regions are treated as noise: the SWAV harness itself (the self-contained .NET runtime and
    /// the memory-acquisition tool) and the vanilla Windows/WSB image (system, shell and the bundled Edge WebView). A
    /// sample under analysis runs as its own process and is deliberately NOT on this list.
    /// <para>
    /// Volatility reads the process name from <c>EPROCESS.ImageFileName</c>, a fixed 14-char field, so long names arrive
    /// truncated (e.g. <c>SWAV.Runtime.exe</c> → <c>SWAV.Runtime.e</c>). Matching therefore compares both sides in that
    /// same canonical form — lower-cased, the ".exe" ensured, truncated to 14 — so a truncated name still matches and an
    /// unrelated name that merely shares a prefix (e.g. <c>dwmripper.exe</c> vs <c>dwm.exe</c>) does not.
    /// </para>
    /// </summary>
    public static bool IsInfrastructureProcess(string processName) => Infrastructure.Contains(Canonicalize(processName));

    // Volatility truncates EPROCESS.ImageFileName to this many characters; compare names in the same truncated form.
    private const int VolatilityNameWidth = 14;

    private static string Canonicalize(string name)
    {
        var n = name.Trim().ToLowerInvariant();
        return n.Length > VolatilityNameWidth ? n[..VolatilityNameWidth] : n;
    }

    private static readonly HashSet<string> Infrastructure = BuildInfrastructure(
    [
        // SWAV harness (the sensor is a self-contained .NET single-file exe — its JIT is the single biggest noise source).
        "swav.runtime", "go-winpmem-signed", "winpmem64", "winpmem_mini_x64", "sysmon64",
        // Vanilla WSB / Windows image: kernel, services, shell, and the bundled Edge WebView.
        "system", "registry", "smss", "csrss", "wininit", "winlogon", "services", "lsass", "lsaiso",
        "svchost", "fontdrvhost", "dwm", "explorer", "sihost", "taskhostw", "conhost", "rdpclip",
        "ctfmon", "runtimebroker", "shellhost", "shellexperiencehost", "startmenuexperiencehost",
        "searchhost", "userinit", "dllhost", "spoolsv", "msedgewebview2", "msedge", "securityhealthservice",
        "wmiprvse", "audiodg", "wudfhost", "backgroundtaskhost", "smartscreen", "cmd",
    ]);

    // Build the comparison set in the same canonical form the lookups use: ensure a ".exe" (Volatility keeps the
    // extension) then truncate to the 14-char width, so a 14-char truncated process name matches its full entry.
    private static HashSet<string> BuildInfrastructure(IEnumerable<string> names)
    {
        var set = new HashSet<string>(StringComparer.Ordinal);
        foreach (var raw in names)
        {
            var withExt = raw.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? raw : raw + ".exe";
            set.Add(Canonicalize(withExt));
        }
        return set;
    }
}
