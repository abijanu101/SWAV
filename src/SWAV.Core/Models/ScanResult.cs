namespace SWAV.Core.Models;

/// <summary>
/// The outcome of running a sample through a detection stage. <see cref="Verdict"/> is the stage's conclusive
/// decision (a definitive detector matched ⇒ <see cref="Verdict.Deny"/>). <see cref="Score"/> is the accumulated
/// probability from the soft detectors — the prior the next stage (dynamic analysis) starts from; for a definitive
/// deny it is 1.0.
/// </summary>
public sealed record ScanResult(
    Sample Sample,
    Verdict Verdict,
    IReadOnlyList<DetectorVerdict> DetectorVerdicts,
    double Score);
