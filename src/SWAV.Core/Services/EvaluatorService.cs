using SWAV.Core.Models;

namespace SWAV.Core.Services;

public sealed class EvaluatorService : IEvaluatorService
{
    public EvaluationReport Evaluate(IEnumerable<ScanResult> results)
        => throw new NotImplementedException();
}
