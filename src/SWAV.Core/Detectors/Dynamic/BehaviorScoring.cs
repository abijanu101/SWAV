namespace SWAV.Core.Detectors.Dynamic;

/// <summary>Sigma rule severity, as Hayabusa reports it on each detection.</summary>
public enum SigmaLevel
{
    Informational,
    Low,
    Medium,
    High,
    Critical,
}

/// <summary>
/// Turns Hayabusa's Sigma detections into a single Behavior suspicion score in the open interval (0,1). Pure and
/// side-effect-free so it can be unit-tested without Sysmon or Hayabusa; the detector supplies the detections.
/// </summary>
public static class BehaviorScoring
{
    /// <summary>Score when nothing matched — a low, non-zero baseline (benign is rarely provably 0).</summary>
    public const double NoDetections = 0.05;

    /// <summary>Per-level suspicion weight. Capped below 1.0 so <c>RiskScore.Evidence</c> (a logit) stays finite.</summary>
    public static double Weight(SigmaLevel level) => level switch
    {
        SigmaLevel.Critical => 0.95,
        SigmaLevel.High => 0.85,
        SigmaLevel.Medium => 0.60,
        SigmaLevel.Low => 0.35,
        _ => 0.15,   // Informational
    };

    /// <summary>
    /// The Behavior score is the weight of the single highest-severity <em>actionable</em> detection — explainable
    /// ("flagged because one High-severity Sigma rule fired") and robust to the detection count varying run to run.
    /// <see cref="SigmaLevel.Informational"/> hits are Hayabusa's timeline entries (an event merely happened), not
    /// threats, so they are ignored. No actionable detections ⇒ the baseline. A count-aware (noisy-OR) variant can
    /// replace this later without touching callers.
    /// </summary>
    public static double Score(IEnumerable<SigmaLevel> levels)
    {
        var best = NoDetections;
        foreach (var level in levels)
            if (level != SigmaLevel.Informational)
                best = Math.Max(best, Weight(level));
        return best;
    }

    /// <summary>Parse Hayabusa's level text tolerantly (it abbreviates: "crit"/"med"/"info"...). Null if unrecognised.</summary>
    public static SigmaLevel? ParseLevel(string? raw)
    {
        var s = raw?.Trim().ToLowerInvariant();
        return s switch
        {
            null or "" => null,
            _ when s.StartsWith("crit") => SigmaLevel.Critical,
            _ when s.StartsWith("high") => SigmaLevel.High,
            _ when s.StartsWith("med") => SigmaLevel.Medium,
            _ when s.StartsWith("low") => SigmaLevel.Low,
            _ when s.StartsWith("info") => SigmaLevel.Informational,
            _ => null,
        };
    }
}
