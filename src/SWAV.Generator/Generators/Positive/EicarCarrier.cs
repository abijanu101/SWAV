namespace SWAV.Generator.Generators.Positive;

// EICAR embedded in a larger "carrier" body, so the file is big enough for fuzzy hashing to actually operate —
// unlike the raw 68-byte EICAR, which ssdeep caps at a low score because the input is below its block-size floor
// (see the appendix in docs/results.md). This is what lets the staircase tell the full story:
//
//   • exact SHA-256 catches only the one canonical EICAR we hold a hash for;
//   • fuzzy ssdeep is seeded with the REFERENCE carrier, so it also catches the MILD variants (near-duplicates) —
//     the "slight variants still caught" step the exact hash missed;
//   • but the HEAVY variants diverge too far for fuzzy (different body), so ssdeep misses them — "but not all";
//   • every carrier still contains the EICAR string, so YARA's content rule catches every one.
//
// The EICAR bytes come from EicarVariants (kept base64 there so they never sit raw in our own assembly). The filler
// is deterministic pseudo-random — high-entropy, so ssdeep does not degenerate the way repeated content would.
public static class EicarCarrier
{
    private const int BodyLength = 3000;

    // The reference known-bad file whose ssdeep is seeded into the DB: fillerA with EICAR embedded in the middle.
    public static byte[] Reference() => Embed(Filler(seed: 100), EicarVariants.Canonical());

    // Near-duplicates of the reference (a handful of bytes flipped): ssdeep scores these ~75-85, above the 70
    // threshold, so fuzzy hashing CATCHES them even though their SHA-256 differs from the reference.
    public static IReadOnlyList<byte[]> MildVariants() =>
    [
        Flip(Reference(), flips: 10),
        Flip(Reference(), flips: 18),
    ];

    // Heavily mutated carriers (a different body) that still contain EICAR: ssdeep scores these near 0, below the
    // threshold, so fuzzy hashing MISSES them — but YARA still matches the embedded EICAR string.
    public static IReadOnlyList<byte[]> HeavyVariants() =>
    [
        Embed(Filler(seed: 200), EicarVariants.Canonical()),
        Embed([.. Filler(seed: 100)[..(BodyLength / 2)].Reverse(), .. Filler(seed: 300)[..(BodyLength / 2)]], EicarVariants.Canonical()),
    ];

    private static byte[] Filler(int seed)
    {
        var buffer = new byte[BodyLength];
        new Random(seed).NextBytes(buffer);
        return buffer;
    }

    private static byte[] Embed(byte[] body, byte[] mark) =>
        [.. body[..(body.Length / 2)], .. mark, .. body[(body.Length / 2)..]];

    private static byte[] Flip(byte[] source, int flips)
    {
        var copy = (byte[])source.Clone();
        for (var i = 0; i < flips; i++)
            copy[(i * 37 + 5) % copy.Length] ^= 0xFF;
        return copy;
    }
}
