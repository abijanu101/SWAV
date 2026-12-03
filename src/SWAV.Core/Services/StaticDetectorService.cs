using SWAV.Core.Detectors;
using SWAV.Core.Models;

namespace SWAV.Core.Services;

/// <summary>
/// Owns and orchestrates the on-host static detectors, running them in order and treating their verdicts by kind:
/// <list type="bullet">
/// <item><b>Definitive</b> (signature, ssdeep, YARA) — a match <em>is</em> proof, so the scan short-circuits to a
/// <see cref="Verdict.Deny"/> the moment one matches (a miss contributes nothing). These are cheap, so they run
/// first.</item>
/// <item><b>Probabilistic</b> (EMBER) — a soft signal that never convicts on its own. Its probability is folded into
/// a running log-odds score (see <see cref="RiskScore"/>); the resulting probability is reported as
/// <see cref="ScanResult.Score"/> and becomes the <em>prior the dynamic stage starts from</em>. The static stage
/// deliberately applies no threshold to it — the early-exit decision for soft evidence belongs to the dynamic
/// layer, which this prior seeds.</item>
/// </list>
/// So absent a definitive match the static verdict is always <see cref="Verdict.Allow"/> (i.e. "not conclusively
/// blocked; carried forward as a prior"), never a conviction on entropy alone.
/// </summary>
public sealed class StaticDetectorService(IEnumerable<IStaticDetector> detectors, double basePrior = RiskScore.BasePrior)
    : IStaticDetectorService
{
    private readonly IReadOnlyList<IStaticDetector> _detectors = [.. detectors];
    private readonly double _basePrior = basePrior;

    public async Task<ScanResult> ScanAsync(Sample sample, CancellationToken cancellationToken = default)
    {
        var verdicts = new List<DetectorVerdict>(_detectors.Count);
        var logOdds = RiskScore.Logit(_basePrior);

        foreach (var detector in _detectors)
        {
            cancellationToken.ThrowIfCancellationRequested();

            var verdict = await detector.AnalyzeAsync(sample, cancellationToken);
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
