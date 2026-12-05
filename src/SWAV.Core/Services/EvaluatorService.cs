using SWAV.Core.Models;

namespace SWAV.Core.Services;

/// <summary>Counts a confusion matrix from labelled scan results. A sample counts as "flagged" when the pipeline's
/// verdict is <see cref="Verdict.Deny"/>; samples with no ground-truth label are skipped. Pure and synchronous.</summary>
public sealed class EvaluatorService : IEvaluatorService
{
    public EvaluationReport Evaluate(IEnumerable<ScanResult> results)
    {
        int tp = 0, fp = 0, tn = 0, fn = 0;
        foreach (var result in results)
        {
            if (result.Sample.IsMalicious is not bool malicious)
                continue;   // unlabelled — nothing to score against

            var denied = result.Verdict == Verdict.Deny;
            if (malicious) { if (denied) tp++; else fn++; }
            else { if (denied) fp++; else tn++; }
        }
        return new EvaluationReport(tp, fp, tn, fn);
    }
}
