namespace SWAV.Core.Models;

/// <summary>The outcome of running a sample through a detection stage.</summary>
public sealed record ScanResult(Sample Sample, Verdict Verdict, IReadOnlyList<DetectorVerdict> DetectorVerdicts);
