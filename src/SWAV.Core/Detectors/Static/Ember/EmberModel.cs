using Microsoft.ML;
using Microsoft.ML.Data;

namespace SWAV.Core.Detectors.Static.Ember;

/// <summary>
/// The EMBER PE-feature classifier: a LightGBM binary model (via ML.NET) over <see cref="EmberFeatures"/>. Trains
/// from labelled feature rows with a train/test split and reports metrics; saves/loads a <c>.zip</c> model; and
/// predicts a malicious probability for a feature vector at inference time.
/// </summary>
public sealed class EmberModel
{
    public sealed class Row
    {
        [VectorType(EmberFeatures.FeatureCount)]
        public float[] Features { get; set; } = [];
        public bool Label { get; set; }
    }

    private sealed class Prediction
    {
        public bool PredictedLabel { get; set; }
        public float Probability { get; set; }
    }

    public sealed record Metrics(double Accuracy, double AreaUnderRocCurve, double F1Score, long TrainRows, long TestRows);

    private readonly MLContext _ml;
    private readonly ITransformer _model;
    private readonly PredictionEngine<Row, Prediction> _engine;
    private readonly object _engineLock = new();   // PredictionEngine is not thread-safe

    private EmberModel(MLContext ml, ITransformer model)
    {
        _ml = ml;
        _model = model;
        _engine = ml.Model.CreatePredictionEngine<Row, Prediction>(model);
    }

    /// <summary>Malicious probability (0..1) for a 512-feature vector.</summary>
    public float PredictProbability(float[] features)
    {
        lock (_engineLock)
            return _engine.Predict(new Row { Features = features }).Probability;
    }

    public static EmberModel Load(string modelPath)
    {
        var ml = new MLContext(seed: 1);
        using var stream = File.OpenRead(modelPath);
        var model = ml.Model.Load(stream, out _);
        return new EmberModel(ml, model);
    }

    /// <summary>Train a model from labelled rows, save it to <paramref name="modelPath"/>, and return test metrics.</summary>
    public static Metrics Train(IReadOnlyList<Row> rows, string modelPath, double testFraction = 0.2)
    {
        var ml = new MLContext(seed: 1);
        var data = ml.Data.LoadFromEnumerable(rows);
        var split = ml.Data.TrainTestSplit(data, testFraction, seed: 1);

        var pipeline = ml.BinaryClassification.Trainers.LightGbm(labelColumnName: "Label", featureColumnName: "Features");
        var model = pipeline.Fit(split.TrainSet);

        var evaluated = ml.BinaryClassification.Evaluate(model.Transform(split.TestSet), labelColumnName: "Label");

        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(modelPath))!);
        ml.Model.Save(model, data.Schema, modelPath);

        var testRows = CountRows(ml, split.TestSet);
        return new Metrics(evaluated.Accuracy, evaluated.AreaUnderRocCurve, evaluated.F1Score, rows.Count - testRows, testRows);
    }

    private static long CountRows(MLContext ml, IDataView view)
        => ml.Data.CreateEnumerable<Row>(view, reuseRowObject: true).LongCount();
}
