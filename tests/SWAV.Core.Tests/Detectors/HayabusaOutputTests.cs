using SWAV.Core.Detectors.Dynamic;

namespace SWAV.Core.Tests.Detectors;

public sealed class HayabusaOutputTests
{
    [Fact]
    public void Reads_levels_from_jsonl_detections_in_order()
    {
        var jsonl = string.Join('\n',
            """{"Timestamp":"2026-12-05T05:00:00Z","RuleTitle":"Suspicious PowerShell","Level":"high","EventID":1}""",
            """{"Timestamp":"2026-12-05T05:00:01Z","RuleTitle":"Proc Access","Level":"medium","EventID":10}""",
            """{"Timestamp":"2026-12-05T05:00:02Z","RuleTitle":"Known bad","Level":"crit","EventID":1}""");

        var levels = HayabusaOutput.ReadLevels(jsonl);

        Assert.Equal([SigmaLevel.High, SigmaLevel.Medium, SigmaLevel.Critical], levels);
    }

    [Fact]
    public void Skips_blank_lines_and_non_json_banner_lines()
    {
        var jsonl = string.Join('\n',
            "Hayabusa v3.4.0 - Yamato Security",
            "",
            """{"RuleTitle":"x","Level":"low"}""",
            "   ",
            "Total detections: 1");

        var levels = HayabusaOutput.ReadLevels(jsonl);

        Assert.Equal([SigmaLevel.Low], levels);
    }

    [Fact]
    public void Ignores_detections_with_a_missing_or_unrecognised_level()
    {
        var jsonl = string.Join('\n',
            """{"RuleTitle":"no level here","EventID":1}""",
            """{"RuleTitle":"weird","Level":"bogus"}""",
            """{"RuleTitle":"ok","Level":"high"}""");

        var levels = HayabusaOutput.ReadLevels(jsonl);

        Assert.Equal([SigmaLevel.High], levels);
    }

    [Fact]
    public void Empty_output_yields_no_levels_so_the_score_is_the_baseline()
    {
        var levels = HayabusaOutput.ReadLevels("");
        Assert.Empty(levels);
        Assert.Equal(BehaviorScoring.NoDetections, BehaviorScoring.Score(levels));
    }
}
