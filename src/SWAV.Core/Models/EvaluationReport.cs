namespace SWAV.Core.Models;

/// <summary>Confusion-matrix counts over a set of labelled scan results, plus the rates derived from them.</summary>
public sealed record EvaluationReport(int TruePositives, int FalsePositives, int TrueNegatives, int FalseNegatives)
{
    /// <summary>Total labelled samples the report covers.</summary>
    public int Total => TruePositives + FalsePositives + TrueNegatives + FalseNegatives;

    /// <summary>Fraction of all samples classified correctly.</summary>
    public double Accuracy => Total == 0 ? 0.0 : (TruePositives + TrueNegatives) / (double)Total;

    /// <summary>False-positive rate: benign samples wrongly denied.</summary>
    public double FalsePositiveRate
        => FalsePositives + TrueNegatives == 0 ? 0.0 : FalsePositives / (double)(FalsePositives + TrueNegatives);

    /// <summary>False-negative rate: malicious samples not denied.</summary>
    public double FalseNegativeRate
        => FalseNegatives + TruePositives == 0 ? 0.0 : FalseNegatives / (double)(FalseNegatives + TruePositives);
}
