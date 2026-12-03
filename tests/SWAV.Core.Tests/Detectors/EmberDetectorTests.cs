using SWAV.Core.Detectors.Static;
using SWAV.Core.Detectors.Static.Ember;
using SWAV.Core.Models;

namespace SWAV.Core.Tests.Detectors;

// End-to-end exercise of the EMBER path without the EMBER dataset: train on byte-level features of low-entropy
// ("benign") vs high-entropy ("malicious") blobs, then check the detector classifies fresh files. Entropy is a
// strong, deterministic separator, so a small model learns it reliably.
public sealed class EmberDetectorTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("swav-ember-").FullName;
    private readonly string _model;

    public EmberDetectorTests()
    {
        _model = Path.Combine(_dir, "ember.zip");

        var rows = new List<EmberModel.Row>();
        for (var i = 0; i < 120; i++)
        {
            rows.Add(new EmberModel.Row { Features = EmberFeatures.Extract(LowEntropy(8192, i)), Label = false });
            rows.Add(new EmberModel.Row { Features = EmberFeatures.Extract(HighEntropy(8192, i)), Label = true });
        }
        EmberModel.Train(rows, _model);
    }

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    // Low entropy: a handful of distinct byte values in a repeating pattern.
    private static byte[] LowEntropy(int size, int seed)
    {
        var rng = new Random(seed);
        var alphabet = new[] { (byte)rng.Next(0, 8), (byte)rng.Next(8, 16) };
        var data = new byte[size];
        for (var i = 0; i < size; i++)
            data[i] = alphabet[i % alphabet.Length];
        return data;
    }

    private static byte[] HighEntropy(int size, int seed)
    {
        var data = new byte[size];
        new Random(seed + 10_000).NextBytes(data);
        return data;
    }

    private string WriteFile(string name, byte[] content)
    {
        var path = Path.Combine(_dir, name);
        File.WriteAllBytes(path, content);
        return path;
    }

    [Fact]
    public void Training_reports_sensible_metrics()
    {
        var metrics = EmberModel.Train(
            [.. Enumerable.Range(0, 120).SelectMany(i => new[]
            {
                new EmberModel.Row { Features = EmberFeatures.Extract(LowEntropy(8192, i)), Label = false },
                new EmberModel.Row { Features = EmberFeatures.Extract(HighEntropy(8192, i)), Label = true },
            })],
            Path.Combine(_dir, "metrics.zip"));

        Assert.True(metrics.AreaUnderRocCurve > 0.9, $"AUC was {metrics.AreaUnderRocCurve}");
        Assert.True(metrics.TestRows > 0);
    }

    [Fact]
    public async Task Flags_a_high_entropy_sample()
    {
        var file = WriteFile("packed.bin", HighEntropy(8192, 777));
        var verdict = await new EmberDetector(_model).AnalyzeAsync(new Sample(file));
        Assert.True(verdict.IsMalicious);
        Assert.Equal("EMBER", verdict.Detector);
    }

    [Fact]
    public async Task Does_not_flag_a_low_entropy_sample()
    {
        var file = WriteFile("plain.bin", LowEntropy(8192, 777));
        Assert.False((await new EmberDetector(_model).AnalyzeAsync(new Sample(file))).IsMalicious);
    }

    [Fact]
    public async Task Abstains_when_no_model_is_present()
    {
        var file = WriteFile("x.bin", HighEntropy(8192, 1));
        var verdict = await new EmberDetector(Path.Combine(_dir, "absent.zip")).AnalyzeAsync(new Sample(file));
        Assert.False(verdict.IsMalicious);
    }
}
