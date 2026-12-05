using SWAV.Core.Detectors.Static.Ember;
using SWAV.Core.Models;

namespace SWAV.Core.Detectors.Static;

/// <summary>
/// PE-feature based ML classifier trained on EMBER. Loads a LightGBM model (<see cref="EmberModel"/>) from disk and
/// extracts the byte-level <see cref="EmberFeatures"/> from the sample.
/// <para>
/// By default it reports the model's probability as a <em>soft</em> signal (<see cref="DetectorKind.Probabilistic"/>)
/// — it never convicts on its own, and this probability becomes the prior the dynamic stage starts from. Pass
/// <paramref name="deciderThreshold"/> to instead make it a <see cref="DetectorKind.Definitive"/> decider that
/// denies when <c>probability ≥ threshold</c>; this is used to demonstrate <em>why</em> a byte-statistics model
/// should not be a hard decider (it false-positives on benign packers). If no trained model is present the detector
/// abstains rather than throwing, so the pipeline still runs before the model is built.
/// </para>
/// </summary>
public sealed class EmberDetector(string modelPath, double? deciderThreshold = null) : IStaticDetector
{
    private readonly Lazy<EmberModel?> _model = new(() => File.Exists(modelPath) ? EmberModel.Load(modelPath) : null);

    public string Name => "EMBER";

    public DetectorVerdict Analyze(Sample sample, CancellationToken cancellationToken = default)
    {
        if (_model.Value is null || !File.Exists(sample.Path))
            return deciderThreshold is null
                ? DetectorVerdict.Probabilistic(Name, 0.5)      // abstain: neutral, moves the score by nothing
                : DetectorVerdict.Definitive(Name, matched: false);

        cancellationToken.ThrowIfCancellationRequested();
        var bytes = File.ReadAllBytes(sample.Path);
        var probability = _model.Value.PredictProbability(EmberFeatures.Extract(bytes));

        return deciderThreshold is double threshold
            ? DetectorVerdict.Definitive(Name, probability >= threshold)
            : DetectorVerdict.Probabilistic(Name, probability);
    }
}
