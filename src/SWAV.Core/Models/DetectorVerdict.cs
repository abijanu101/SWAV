namespace SWAV.Core.Models;

/// <summary>How conclusive a detector's signal is.</summary>
public enum DetectorKind
{
    /// <summary>A match is proof (signature, ssdeep, YARA). A positive match denies immediately; a miss says nothing.</summary>
    Definitive,

    /// <summary>A probability in [0,1] (EMBER, and the dynamic heuristics). Accumulated as evidence, never conclusive
    /// on its own — it seeds/adjusts the risk score rather than deciding it.</summary>
    Probabilistic,
}

/// <summary>
/// One detector's output. A <see cref="DetectorKind.Definitive"/> detector reports a match via <see cref="Score"/>
/// (1 = matched, 0 = clear); a <see cref="DetectorKind.Probabilistic"/> detector reports P(malicious) as
/// <see cref="Score"/>. The aggregation treats the two differently: a definitive match short-circuits to a deny,
/// while probabilistic scores are combined as log-odds evidence.
/// </summary>
public sealed record DetectorVerdict(string Detector, DetectorKind Kind, double Score)
{
    /// <summary>Display convenience only (not the pipeline decision): a definitive match, or a probabilistic score
    /// that leans malicious (&gt; 0.5, so a neutral 0.5 abstain does not count).</summary>
    public bool IsMalicious => Kind == DetectorKind.Definitive ? Score > 0.0 : Score > 0.5;

    /// <summary>A conclusive detector: <paramref name="matched"/> true denies immediately, false contributes nothing.</summary>
    public static DetectorVerdict Definitive(string detector, bool matched)
        => new(detector, DetectorKind.Definitive, matched ? 1.0 : 0.0);

    /// <summary>A soft detector reporting P(malicious). 0.5 is neutral (an abstaining detector).</summary>
    public static DetectorVerdict Probabilistic(string detector, double probability)
        => new(detector, DetectorKind.Probabilistic, probability);
}
