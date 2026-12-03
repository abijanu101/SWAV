using SWAV.Core.Detectors.Static.Ember;

namespace SWAV.Core.Tests.Detectors;

public sealed class EmberFeaturesTests
{
    private static byte[] Random(int size, int seed)
    {
        var bytes = new byte[size];
        new Random(seed).NextBytes(bytes);
        return bytes;
    }

    [Fact]
    public void Extract_returns_512_features()
        => Assert.Equal(512, EmberFeatures.Extract(Random(8192, 1)).Length);

    [Fact]
    public void Each_group_is_normalized_to_sum_one()
    {
        var v = EmberFeatures.Extract(Random(8192, 1));
        Assert.Equal(1.0, v[..256].Sum(), precision: 4);     // histogram
        Assert.Equal(1.0, v[256..].Sum(), precision: 4);     // byte-entropy
    }

    [Fact]
    public void Extraction_is_deterministic()
    {
        var data = Random(8192, 7);
        Assert.Equal(EmberFeatures.Extract(data), EmberFeatures.Extract(data));
    }

    [Fact]
    public void Different_content_yields_different_vectors()
        => Assert.NotEqual(EmberFeatures.Extract(Random(8192, 1)), EmberFeatures.Extract(Random(8192, 2)));

    [Fact]
    public void FromRawCounts_normalizes_a_uniform_histogram()
    {
        var histogram = Enumerable.Repeat(4, 256).ToArray();   // uniform counts
        var byteEntropy = new int[256];
        byteEntropy[0] = 10;

        var v = EmberFeatures.FromRawCounts(histogram, byteEntropy);

        Assert.All(v[..256], x => Assert.Equal(1.0 / 256, x, precision: 5));
        Assert.Equal(1.0f, v[256]);   // only bin with counts
    }

    [Fact]
    public void Empty_file_produces_all_zeros()
        => Assert.All(EmberFeatures.Extract([]), x => Assert.Equal(0, x));
}
