namespace SWAV.Core.Models;

public enum DetectorKind
{
    Definitive,
    Probabilistic,
}

public sealed record DetectorVerdict(string Detector, DetectorKind Kind, double Score)
{
    public bool IsMalicious => Kind == DetectorKind.Definitive ? Score > 0.0 : Score > 0.5;

    public static DetectorVerdict Definitive(string detector, bool matched)
        => new(detector, DetectorKind.Definitive, matched ? 1.0 : 0.0);

    public static DetectorVerdict Probabilistic(string detector, double probability)
        => new(detector, DetectorKind.Probabilistic, probability);
}
