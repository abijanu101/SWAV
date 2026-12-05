using System.Diagnostics;
using System.Text;

namespace SWAV.Core.Detectors.Dynamic;

/// <summary>
/// Host-side memory analysis. Runs Volatility 3's <c>windows.malware.malfind</c> over the raw RAM image the guest shipped
/// back and turns its findings into a score via <see cref="MemoryScoring"/>. Runs on the host, not the
/// resource-constrained VM. Synchronous: the host stage is one sequential step.
/// <para>
/// Volatility is installed self-contained in its own virtualenv (see <c>setup-tools.ps1</c>); we invoke its
/// <c>vol.exe</c> entry point directly — no system Python needed. malfind scans every process's private VAD regions for
/// executable, non-image-backed memory (the code-injection shape) and we score the regions it reports. The first run
/// downloads kernel symbols (cached thereafter). Parsing and scoring the CSV are pure and fully tested. Any failure
/// yields the baseline — "no memory evidence" — exactly like the behavior stage. See docs/wsb.md.
/// </para>
/// </summary>
public sealed class MemoryAnalyzer(string volatilityDirectory, Action<string>? log = null, string? preserveCsvPath = null)
{
    private string Exe => Path.Combine(volatilityDirectory, "venv", "Scripts", "vol.exe");

    // malfind on a multi-GB image reads every process's memory and takes several minutes; a hard ceiling so a stuck run
    // can't stall the whole batch.
    private static readonly TimeSpan MalfindTimeout = TimeSpan.FromMinutes(20);

    /// <summary>True when Volatility is present on the host — otherwise the dynamic stage skips memory analysis.</summary>
    public bool IsAvailable => File.Exists(Exe);

    /// <summary>Run malfind over the image and return the memory score (baseline on any failure/empty findings).</summary>
    public double Analyze(string rawDumpPath)
    {
        try
        {
            if (!IsAvailable) { Log($"vol.exe not found at {Exe} — baseline"); return MemoryScoring.NoFindings; }
            if (!File.Exists(rawDumpPath)) { Log($"no RAM image at {rawDumpPath} — baseline"); return MemoryScoring.NoFindings; }

            var csv = RunMalfind(rawDumpPath);
            if (csv is null) { Log("malfind produced no output — baseline"); return MemoryScoring.NoFindings; }

            if (preserveCsvPath is not null) TryPreserve(csv, preserveCsvPath);

            var regions = ParseMalfind(csv);
            var score = MemoryScoring.Score(regions);
            var actionable = regions.Count(r => !MemoryScoring.IsInfrastructureProcess(r.Process));
            Log($"{regions.Count} malfind region(s), {actionable} actionable (non-infrastructure) -> memory score {score:F2}");
            return score;
        }
        catch (Exception ex)
        {
            Log($"analysis failed ({ex.GetType().Name}: {ex.Message}) — baseline");
            return MemoryScoring.NoFindings;
        }
    }

    /// <summary>
    /// Parse Volatility <c>windows.malfind</c> CSV output into regions. Columns are
    /// <c>TreeDepth,PID,Process,Start VPN,End VPN,Tag,Protection,CommitCharge,PrivateMemory,File output,Notes,Hexdump,Disasm</c>.
    /// Pure and tolerant: the Hexdump/Disasm fields are quoted and contain embedded commas <em>and newlines</em>, so this
    /// is a full RFC-4180 parse (not line-by-line); it skips the header and any short/malformed record.
    /// </summary>
    public static IReadOnlyList<MemoryRegion> ParseMalfind(string csvText)
    {
        var regions = new List<MemoryRegion>();
        foreach (var record in ParseCsvRecords(csvText))
        {
            if (record.Count < 7) continue;                                   // need at least through Protection (index 6)
            if (record[1].Trim().Equals("PID", StringComparison.OrdinalIgnoreCase)) continue;   // header row
            var process = record[2].Trim();
            var protection = record[6].Trim();
            if (process.Length == 0 && protection.Length == 0) continue;
            regions.Add(new MemoryRegion(process, protection));
        }
        return regions;
    }

    // Full RFC-4180 CSV reader: honours double-quoted fields (with "" escapes) that may contain commas, CRs and newlines,
    // so a quoted Disasm/Hexdump spanning several physical lines stays one field and does not shift later columns.
    private static IEnumerable<IReadOnlyList<string>> ParseCsvRecords(string text)
    {
        var fields = new List<string>();
        var sb = new StringBuilder();
        var inQuotes = false;
        var pending = false;   // have we started a record (any char/field) since the last yield?

        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];
            if (inQuotes)
            {
                if (c == '"' && i + 1 < text.Length && text[i + 1] == '"') { sb.Append('"'); i++; }
                else if (c == '"') inQuotes = false;
                else sb.Append(c);
            }
            else switch (c)
            {
                case '"': inQuotes = true; pending = true; break;
                case ',': fields.Add(sb.ToString()); sb.Clear(); pending = true; break;
                case '\r': break;                                             // part of CRLF; the \n ends the record
                case '\n':
                    fields.Add(sb.ToString()); sb.Clear();
                    yield return fields;
                    fields = [];
                    pending = false;
                    break;
                default: sb.Append(c); pending = true; break;
            }
        }

        if (pending || sb.Length > 0) { fields.Add(sb.ToString()); yield return fields; }   // trailing record w/o newline
    }

    // Run Volatility malfind headlessly and return its CSV on stdout, or null on timeout/failure. stderr carries the
    // progress bar and any warnings — drained (so the pipe never blocks) but only a short tail is logged.
    private string? RunMalfind(string rawDumpPath)
    {
        var psi = new ProcessStartInfo(Exe)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
            WorkingDirectory = volatilityDirectory,
        };
        // -q quiet, -r csv for a stable machine-readable table; windows.malware.malfind is the current plugin path.
        foreach (var a in new[] { "-q", "-r", "csv", "-f", rawDumpPath, "windows.malware.malfind" })
            psi.ArgumentList.Add(a);

        using var process = Process.Start(psi)
            ?? throw new InvalidOperationException("could not start vol.exe");

        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();

        if (!process.WaitForExit((int)MalfindTimeout.TotalMilliseconds))
        {
            try { process.Kill(entireProcessTree: true); } catch { /* best effort */ }
            Log("malfind exceeded the time ceiling — baseline");
            return null;
        }

        var csv = stdout.GetAwaiter().GetResult();
        Log($"vol.exe exit={process.ExitCode}; {TailOf(stderr.GetAwaiter().GetResult())}");
        return csv.Length > 0 ? csv : null;
    }

    // The last meaningful stderr line, with the \r-driven progress bar collapsed away.
    private static string TailOf(string stderr)
    {
        var line = stderr.Replace('\r', '\n')
            .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .LastOrDefault(l => !l.StartsWith("Progress:", StringComparison.OrdinalIgnoreCase));
        return line is null ? "(no stderr)" : "last: " + line;
    }

    private void TryPreserve(string csvText, string dest)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(dest)!);
            File.WriteAllText(dest, csvText);
            Log($"preserved malfind.csv -> {dest}");
        }
        catch (Exception ex) { Log($"could not preserve malfind.csv ({ex.GetType().Name})"); }
    }

    private void Log(string message) => log?.Invoke($"[memory] {message}");
}
