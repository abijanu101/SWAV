using SWAV.Core.Models;

namespace SWAV.Core.Services;

/// <summary>Calculates performance metrics from labelled scan results.</summary>
public interface IEvaluatorService
{
    EvaluationReport Evaluate(IEnumerable<ScanResult> results);
}
