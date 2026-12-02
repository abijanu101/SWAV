namespace SWAV.Generator;

// Which half of the corpus a generator feeds. Also fixes the label: negatives are benign, positives malicious.
public enum SampleCategory
{
    Negative,
    Positive,
}
