using SWAV.Core.Detectors.Dynamic;

namespace SWAV.Core.Tests.Detectors;

public sealed class MemoryScoringTests
{
    private static MemoryRegion In(string protection, string process = "sample.exe") => new(process, protection);

    [Fact]
    public void No_regions_gives_the_baseline()
        => Assert.Equal(MemoryScoring.NoFindings, MemoryScoring.Score([]));

    [Fact]
    public void Score_is_the_highest_level_in_a_sample_process()
    {
        var regions = new[]
        {
            In("PAGE_EXECUTE_READ"),        // medium
            In("PAGE_EXECUTE_READWRITE"),   // high — the injected RWX
            In("PAGE_EXECUTE"),             // medium
        };

        Assert.Equal(MemoryScoring.Weight(MemoryFindingLevel.High), MemoryScoring.Score(regions));
    }

    [Fact]
    public void Regions_in_infrastructure_processes_are_dropped_as_noise()
    {
        // The exact benign shape we measured: RWX only ever came from the .NET sensor and the browser JIT. Volatility
        // truncates the names (SWAV.Runtime.exe -> SWAV.Runtime.e), which must still be recognised as infrastructure.
        var regions = new[]
        {
            In("PAGE_EXECUTE_READWRITE", "SWAV.Runtime.e"),
            In("PAGE_EXECUTE_READWRITE", "msedgewebview2"),
            In("PAGE_EXECUTE_READ", "svchost.exe"),
        };

        Assert.Equal(MemoryScoring.NoFindings, MemoryScoring.Score(regions));
    }

    [Fact]
    public void Same_region_scores_when_it_is_in_a_non_infrastructure_process()
    {
        Assert.Equal(MemoryScoring.NoFindings,
            MemoryScoring.Score([In("PAGE_EXECUTE_READWRITE", "SWAV.Runtime.e")]));
        Assert.Equal(MemoryScoring.Weight(MemoryFindingLevel.High),
            MemoryScoring.Score([In("PAGE_EXECUTE_READWRITE", "ransomware.exe")]));
    }

    [Theory]
    [InlineData("PAGE_EXECUTE_READWRITE", MemoryFindingLevel.High)]
    [InlineData("PAGE_EXECUTE_WRITECOPY", MemoryFindingLevel.High)]
    [InlineData("PAGE_EXECUTE_READ", MemoryFindingLevel.Medium)]
    [InlineData("PAGE_EXECUTE", MemoryFindingLevel.Medium)]
    [InlineData("SOME_FUTURE_PROT", MemoryFindingLevel.Medium)]   // malfind flagged it ⇒ never silently zero
    public void Protection_maps_to_level(string protection, MemoryFindingLevel expected)
        => Assert.Equal(expected, MemoryScoring.LevelForProtection(protection));

    [Theory]
    [InlineData("SWAV.Runtime.e", true)]      // Volatility-truncated SWAV.Runtime.exe
    [InlineData("SWAV.Runtime.exe", true)]    // full name (offline/debug)
    [InlineData("svchost.exe", true)]
    [InlineData("msedgewebview2", true)]      // truncated msedgewebview2.exe
    [InlineData("StartMenuExper", true)]      // truncated StartMenuExperienceHost.exe
    [InlineData("dwm.exe", true)]
    [InlineData("dwmripper.exe", false)]      // shares a prefix with dwm but is NOT infrastructure
    [InlineData("ransomware.exe", false)]
    [InlineData("ps_spawn_01.exe", false)]
    public void Infrastructure_processes_are_recognised(string name, bool expected)
        => Assert.Equal(expected, MemoryScoring.IsInfrastructureProcess(name));
}
