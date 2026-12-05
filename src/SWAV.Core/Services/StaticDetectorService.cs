using SWAV.Core.Detectors;
using SWAV.Core.Models;
using SWAV.Core.Numerics;

namespace SWAV.Core.Services;

public sealed class StaticDetectorService(IEnumerable<IStaticDetector> detectors, double basePrior = RiskScore.BasePrior)
    : IStaticDetectorService
{
    private readonly IReadOnlyList<IStaticDetector> _detectors = [.. detectors];
    private readonly double _basePrior = basePrior;

    public ScanResult Scan(Sample sample, CancellationToken cancellationToken = default)
    {
        var verdicts = new List<DetectorVerdict>(_detectors.Count);
        var logOdds = RiskScore.Logit(_basePrior);

        foreach (var detector in _detectors)
        {
            cancellationToken.ThrowIfCancellationRequested();

            var verdict = detector.Analyze(sample, cancellationToken);
            verdicts.Add(verdict);

            if (verdict.Kind == DetectorKind.Definitive)
            {
                if (verdict.Score > 0.0)
                    return new ScanResult(sample, Verdict.Deny, verdicts, Score: 1.0);  // conclusive match
                continue;                                                                // a miss says nothing
            }

            // Probabilistic: accumulate as log-odds evidence. Never early-exits here — the threshold lives downstream.
            logOdds += RiskScore.Evidence(verdict.Score, _basePrior);
        }

        return new ScanResult(sample, Verdict.Allow, verdicts, Score: RiskScore.Sigmoid(logOdds));
    }
}
