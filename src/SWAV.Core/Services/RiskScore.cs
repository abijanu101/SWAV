namespace SWAV.Core.Services;

/// <summary>
/// Log-odds evidence accumulation shared by the static stage and (eventually) the dynamic stage. The running risk
/// lives in <em>log-odds</em>: a probabilistic signal adds its log-likelihood ratio relative to a base prior, and
/// the final probability is the logistic of the accumulated score. This is what lets EMBER's probability become the
/// <em>starting probability</em> that the weaker dynamic signals then nudge up or down, with the early-exit
/// threshold applied once, at the end.
/// </summary>
public static class RiskScore
{
    /// <summary>Neutral prior: a detector reporting this moves the score by nothing.</summary>
    public const double BasePrior = 0.5;

    public static double Logit(double p) => Math.Log(Clamp(p) / (1.0 - Clamp(p)));

    public static double Sigmoid(double x) => 1.0 / (1.0 + Math.Exp(-x));

    /// <summary>The log-likelihood ratio a probabilistic signal contributes, relative to <paramref name="basePrior"/>.
    /// A signal equal to the prior contributes 0; above it pushes malicious, below it pushes benign.</summary>
    public static double Evidence(double probability, double basePrior = BasePrior)
        => Logit(probability) - Logit(basePrior);

    // Keep probabilities off the 0/1 asymptotes so the log-odds stay finite.
    private static double Clamp(double p) => Math.Clamp(p, 1e-6, 1.0 - 1e-6);
}
