using SWAV.Core.Detectors.Dynamic;

namespace SWAV.Core.Tests.Detectors;

public sealed class BehaviorScoringTests
{
    [Fact]
    public void Score_of_no_detections_is_the_low_baseline()
        => Assert.Equal(BehaviorScoring.NoDetections, BehaviorScoring.Score([]));

    [Fact]
    public void Score_is_the_highest_severity_weight()
    {
        var levels = new[] { SigmaLevel.Low, SigmaLevel.High, SigmaLevel.Medium };
        Assert.Equal(BehaviorScoring.Weight(SigmaLevel.High), BehaviorScoring.Score(levels));
    }

    [Fact]
    public void Informational_hits_are_ignored_as_timeline_noise()
    {
        // Only informational hits -> baseline (they are not threats).
        Assert.Equal(BehaviorScoring.NoDetections, BehaviorScoring.Score([SigmaLevel.Informational, SigmaLevel.Informational]));
        // Informational never raises the score above the real signal.
        Assert.Equal(BehaviorScoring.Weight(SigmaLevel.Low),
            BehaviorScoring.Score([SigmaLevel.Informational, SigmaLevel.Low]));
    }

    [Fact]
    public void Weights_rise_with_severity_and_stay_in_the_open_unit_interval()
    {
        SigmaLevel[] ascending = [SigmaLevel.Informational, SigmaLevel.Low, SigmaLevel.Medium, SigmaLevel.High, SigmaLevel.Critical];
        for (var i = 1; i < ascending.Length; i++)
            Assert.True(BehaviorScoring.Weight(ascending[i]) > BehaviorScoring.Weight(ascending[i - 1]));

        Assert.All(ascending, l => Assert.InRange(BehaviorScoring.Weight(l), 0.0 + double.Epsilon, 1.0 - double.Epsilon));
    }

    [Theory]
    [InlineData("critical", SigmaLevel.Critical)]
    [InlineData("crit", SigmaLevel.Critical)]
    [InlineData("HIGH", SigmaLevel.High)]
    [InlineData("med", SigmaLevel.Medium)]
    [InlineData("medium", SigmaLevel.Medium)]
    [InlineData("low", SigmaLevel.Low)]
    [InlineData("info", SigmaLevel.Informational)]
    [InlineData(" Informational ", SigmaLevel.Informational)]
    public void ParseLevel_accepts_hayabusa_level_spellings(string raw, SigmaLevel expected)
        => Assert.Equal(expected, BehaviorScoring.ParseLevel(raw));

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("nonsense")]
    public void ParseLevel_returns_null_for_unrecognised_text(string raw)
        => Assert.Null(BehaviorScoring.ParseLevel(raw));
}
