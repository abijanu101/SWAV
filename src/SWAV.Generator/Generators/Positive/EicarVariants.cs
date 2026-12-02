namespace SWAV.Generator.Generators.Positive;

// The EICAR antivirus test string and its accepted variants. EICAR is the industry's harmless, inert file for
// exercising detectors. The string is kept base64-encoded so the literal bytes never sit contiguously in our own
// assembly (which Defender would otherwise quarantine); it is decoded only at generation time.
//
// The EICAR spec permits the canonical 68-byte string optionally followed by whitespace, up to 128 bytes total.
// Those trailing-whitespace forms are still the detectable test file but differ byte-for-byte, so an exact hash
// misses them while fuzzy/content matching still catches them. SWAV's detector holds only the canonical pattern,
// so embedding the variants is what turns this into a fuzzy-matching test rather than an exact-match one.
public static class EicarVariants
{
    private const string CanonicalBase64 =
        "WDVPIVAlQEFQWzRcUFpYNTQoUF4pN0NDKTd9JEVJQ0FSLVNUQU5EQVJELUFOVElWSVJVUy1URVNULUZJTEUhJEgrSCo=";

    // The exact pattern the detector matches against.
    public static byte[] Canonical() => Convert.FromBase64String(CanonicalBase64);

    // Canonical plus the spec-permitted trailing-whitespace variants.
    public static IReadOnlyList<byte[]> All()
    {
        var c = Canonical();
        return
        [
            c,
            [.. c, (byte)'\r', (byte)'\n'],
            [.. c, (byte)'\n'],
            [.. c, (byte)' ', (byte)' ', (byte)' ', (byte)' '],
            [.. c, (byte)'\t', (byte)' ', (byte)'\r', (byte)'\n'],
        ];
    }
}
