using SWAV.Core.Detectors;
using SWAV.Core.Models;
using SWAV.Core.Services;

namespace SWAV.Core.Tests.Services;

public sealed class StaticDetectorServiceTests
{
    private sealed class FakeDetector(DetectorVerdict verdict) : IStaticDetector
    {
        public string Name => verdict.Detector;
        public bool Called { get; private set; }

        public Task<DetectorVerdict> AnalyzeAsync(Sample sample, CancellationToken cancellationToken = default)
        {
            Called = true;
            return Task.FromResult(verdict);
        }
    }

    private static readonly Sample Sample = new("x.exe");

    [Fact]
    public async Task Allows_when_definitive_detectors_miss()
    {
        var svc = new StaticDetectorService(
            [new FakeDetector(DetectorVerdict.Definitive("a", false)), new FakeDetector(DetectorVerdict.Definitive("b", false))]);

        var result = await svc.ScanAsync(Sample);

        Assert.Equal(Verdict.Allow, result.Verdict);
        Assert.Equal(2, result.DetectorVerdicts.Count);
        Assert.Equal(0.5, result.Score, 6);   // no soft evidence ⇒ stays at the base prior
    }

    [Fact]
    public async Task Denies_and_short_circuits_on_a_definitive_match()
    {
        var first = new FakeDetector(DetectorVerdict.Definitive("a", true));
        var second = new FakeDetector(DetectorVerdict.Definitive("b", true));
        var svc = new StaticDetectorService([first, second]);

        var result = await svc.ScanAsync(Sample);

        Assert.Equal(Verdict.Deny, result.Verdict);
        Assert.Equal(1.0, result.Score);
        Assert.True(first.Called);
        Assert.False(second.Called);                 // early exit skipped the rest
        Assert.Single(result.DetectorVerdicts);
    }

    [Fact]
    public async Task Probabilistic_detector_never_denies_and_sets_the_prior()
    {
        // Even a confident soft signal does not convict on its own — it only sets the prior for the next stage.
        var ember = new FakeDetector(DetectorVerdict.Probabilistic("EMBER", 0.9));
        var svc = new StaticDetectorService([ember]);

        var result = await svc.ScanAsync(Sample);

        Assert.Equal(Verdict.Allow, result.Verdict);
        Assert.True(ember.Called);
        Assert.Equal(0.9, result.Score, 6);          // one soft signal over a 0.5 base ⇒ the score is that signal
    }

    [Fact]
    public async Task Probabilistic_evidence_accumulates_in_log_odds()
    {
        // Two independent 0.6 signals should combine to more than 0.6 (log-odds add).
        var svc = new StaticDetectorService(
            [new FakeDetector(DetectorVerdict.Probabilistic("a", 0.6)), new FakeDetector(DetectorVerdict.Probabilistic("b", 0.6))]);

        var result = await svc.ScanAsync(Sample);

        Assert.Equal(Verdict.Allow, result.Verdict);
        Assert.True(result.Score > 0.6);
        Assert.Equal(0.6923, result.Score, 3);       // sigmoid(2·logit(0.6))
    }

    [Fact]
    public async Task Definitive_match_overrides_an_earlier_soft_signal()
    {
        var ember = new FakeDetector(DetectorVerdict.Probabilistic("EMBER", 0.4));
        var yara = new FakeDetector(DetectorVerdict.Definitive("YARA", true));
        var svc = new StaticDetectorService([ember, yara]);

        var result = await svc.ScanAsync(Sample);

        Assert.Equal(Verdict.Deny, result.Verdict);  // a conclusive match wins regardless of the soft prior
        Assert.Equal(1.0, result.Score);
        Assert.True(yara.Called);
    }

    [Fact]
    public async Task Definitive_miss_contributes_nothing_to_the_prior()
    {
        var svc = new StaticDetectorService(
            [new FakeDetector(DetectorVerdict.Definitive("sig", false)), new FakeDetector(DetectorVerdict.Probabilistic("EMBER", 0.8))]);

        var result = await svc.ScanAsync(Sample);

        Assert.Equal(Verdict.Allow, result.Verdict);
        Assert.Equal(0.8, result.Score, 6);          // the definitive miss left the soft prior untouched
    }
}
