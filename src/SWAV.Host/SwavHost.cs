using SWAV.Core.Services;
using SWAV.Generator;

namespace SWAV.Host;

/// <summary>Runs the evaluation corpus through the static and dynamic pipelines and reports the results.</summary>
public sealed class SwavHost(
    IGeneratorService generator,
    IStaticDetectorService staticDetector,
    IDynamicDetectorService dynamicDetector,
    IEvaluatorService evaluator)
{
    private readonly IGeneratorService _generator = generator;
    private readonly IStaticDetectorService _staticDetector = staticDetector;
    private readonly IDynamicDetectorService _dynamicDetector = dynamicDetector;
    private readonly IEvaluatorService _evaluator = evaluator;

    public Task RunAsync(CancellationToken cancellationToken = default)
        => throw new NotImplementedException();
}
