using SWAV.Core.Detectors.Dynamic;

namespace SWAV.Core.Tests.Detectors;

public sealed class MemoryAnalyzerTests
{
    // The real Volatility windows.malfind CSV shape: header + quoted Hexdump/Disasm fields that contain commas AND
    // embedded newlines (a multi-line disassembly), which a line-by-line parser would split across the wrong columns.
    private const string Csv =
        "TreeDepth,PID,Process,Start VPN,End VPN,Tag,Protection,CommitCharge,PrivateMemory,File output,Notes,Hexdump,Disasm\n" +
        "1,6516,SWAV.Runtime.e,0x7ffeca050000,0x7ffeca050fff,VadS,PAGE_EXECUTE_READWRITE,1,1,Disabled,N/A," +
        "\"00 01 02, 03\",\"0x0: push rax\n0x1: add byte, ptr\n0x4: ret\"\n" +
        "1,7492,msedgewebview2,0x7ffed8040000,0x7ffed8040fff,VadS,PAGE_EXECUTE_READWRITE,1,1,Disabled,N/A,\"aa bb\",\"nop\"\n" +
        "1,7240,ransomware.exe,0x1000,0x1fff,VadS,PAGE_EXECUTE_READWRITE,1,1,Disabled,N/A,\"cc dd\",\"int3\"\n";

    [Fact]
    public void Parses_rows_skipping_the_header()
    {
        var regions = MemoryAnalyzer.ParseMalfind(Csv);

        Assert.Equal(3, regions.Count);
        Assert.Equal(new MemoryRegion("SWAV.Runtime.e", "PAGE_EXECUTE_READWRITE"), regions[0]);
        Assert.Equal(new MemoryRegion("ransomware.exe", "PAGE_EXECUTE_READWRITE"), regions[2]);
    }

    [Fact]
    public void Quoted_multiline_disasm_does_not_shift_the_columns()
    {
        // The first row's Disasm spans three physical lines and its Hexdump contains a comma; Process and Protection
        // must still line up, and the embedded newlines must not be read as extra (malformed) records.
        var regions = MemoryAnalyzer.ParseMalfind(Csv);

        var swav = Assert.Single(regions, r => r.Process == "SWAV.Runtime.e");
        Assert.Equal("PAGE_EXECUTE_READWRITE", swav.Protection);
    }

    [Fact]
    public void Benign_shape_scores_at_baseline_but_the_sample_process_drives_the_verdict()
    {
        // Mirrors the measured benign baseline: RWX only in infrastructure (SWAV.Runtime, msedge) ⇒ baseline; the same
        // region in the sample's own process (ransomware.exe, still alive at capture) ⇒ High.
        var regions = MemoryAnalyzer.ParseMalfind(Csv);

        var benign = regions.Where(r => r.Process != "ransomware.exe");
        Assert.Equal(MemoryScoring.NoFindings, MemoryScoring.Score(benign));

        Assert.Equal(MemoryScoring.Weight(MemoryFindingLevel.High), MemoryScoring.Score(regions));
    }

    [Fact]
    public void Empty_or_header_only_csv_yields_no_regions()
    {
        Assert.Empty(MemoryAnalyzer.ParseMalfind(""));
        Assert.Empty(MemoryAnalyzer.ParseMalfind(
            "TreeDepth,PID,Process,Start VPN,End VPN,Tag,Protection,CommitCharge,PrivateMemory,File output,Notes,Hexdump,Disasm\n"));
    }
}
