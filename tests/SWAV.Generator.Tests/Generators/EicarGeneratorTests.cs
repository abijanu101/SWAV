using System.Text;
using SWAV.Core.Detectors.Static;
using SWAV.Generator;
using SWAV.Generator.Generators.Positive;

namespace SWAV.Generator.Tests.Generators;

public sealed class EicarGeneratorTests : IDisposable
{
    private readonly string _out = Directory.CreateTempSubdirectory("swav-eicar-").FullName;

    public void Dispose() => Directory.Delete(_out, recursive: true);

    // Harmless stand-ins so the real EICAR string is never written to disk mid-test.
    private static readonly byte[][] Variants = [Encoding.ASCII.GetBytes("AAA"), Encoding.ASCII.GetBytes("BBBB")];

    [Fact]
    public async Task Writes_each_variant_verbatim_and_labels_malicious()
    {
        var generator = new EicarGenerator(Variants);
        Assert.Equal("Eicar", generator.Name);
        Assert.Equal(SampleCategory.Positive, generator.Category);

        var produced = await generator.GenerateAsync(_out, count: 2);

        Assert.Equal(2, produced.Count);
        Assert.All(produced, s => Assert.True(s.IsMalicious));
        // The whole file IS the variant — no compilation, no wrapper.
        Assert.Equal(Variants[0], await File.ReadAllBytesAsync(produced[0].Path));
        Assert.Equal(Variants[1], await File.ReadAllBytesAsync(produced[1].Path));
    }

    [Fact]
    public async Task Rotates_through_variants_by_index()
    {
        var produced = await new EicarGenerator(Variants).GenerateAsync(_out, count: 3);

        // count 3 over 2 variants ⇒ variant[0], variant[1], variant[0].
        Assert.Equal(Variants[0], await File.ReadAllBytesAsync(produced[0].Path));
        Assert.Equal(Variants[1], await File.ReadAllBytesAsync(produced[1].Path));
        Assert.Equal(Variants[0], await File.ReadAllBytesAsync(produced[2].Path));
    }

    // Defender-safe (hashes the bytes in memory, never writes EICAR to disk): proves the canonical variant really is
    // the EICAR test file, so seeding its published SHA-256 makes the signature detector catch a canonical sample.
    [Fact]
    public void Canonical_variant_is_the_real_eicar_signature()
    {
        var sha = Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(EicarVariants.Canonical()));
        Assert.Equal("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", sha);
    }

    // Evidence for the ssdeep small-input cap (see the appendix in docs/results.md): fuzzy-hashing the EICAR
    // whitespace variants against the canonical hash scores them FAR below the detector's 70 threshold, so fuzzy
    // hashing catches none of the very samples that defeat the exact SHA-256. The variant hashes are visibly
    // near-identical to the canonical, yet ssdeep caps the score because the inputs sit at the floor block size.
    // Hashed in memory so EICAR never touches disk (Defender-safe).
    [Fact]
    public void Fuzzy_hashing_cannot_catch_eicar_variants()
    {
        var all = EicarVariants.All();
        var canonical = SsdeepDetector.ComputeHash(all[0]);
        Assert.False(string.IsNullOrEmpty(canonical));

        // Every spec-permitted whitespace variant (indices 1..n are the ones an exact hash misses) ...
        for (var i = 1; i < all.Count; i++)
        {
            var variant = SsdeepDetector.ComputeHash(all[i]);
            Assert.False(string.IsNullOrEmpty(variant));

            var similarity = SSDEEP.NET.Comparer.Compare(canonical!, variant!);

            // ... scores well under the 70 hit threshold (observed 18/100): the block-size floor caps tiny inputs.
            Assert.True(similarity < 70, $"variant[{i}] scored {similarity}; expected below the 70 hit threshold");
            Assert.InRange(similarity, 1, 40);
        }
    }

    // Evidence that the cap above is a SIZE effect, not an intrinsic inability to match near-duplicates. Holds the
    // difference constant — a single byte flipped near the start — and varies ONLY the length: the same pair scores
    // below the 70 threshold when tiny but far above it once the file is a few hundred bytes. Observed sweep:
    //   64 B -> 26, 128 B -> 44, 256 B -> 86, 512 B -> 94, 1024 B -> 99. So EICAR's 68-byte size is the whole reason
    // the solo variants scored 18 — give ssdeep enough bytes and the identical difference is a clear near-duplicate.
    [Fact]
    public void Ssdeep_cap_is_a_size_effect_not_a_content_limit()
    {
        var baseBuf = new byte[4096];
        new Random(12345).NextBytes(baseBuf);
        var nearDup = (byte[])baseBuf.Clone();
        nearDup[10] ^= 0xFF;   // one fixed byte difference, independent of how many bytes we then compare

        int SimAt(int k) => SSDEEP.NET.Comparer.Compare(
            SsdeepDetector.ComputeHash(baseBuf[..k])!, SsdeepDetector.ComputeHash(nearDup[..k])!);

        var tiny  = SimAt(64);     // ~26 — capped, would NOT be caught
        var large = SimAt(4096);   // ~99 — unmistakable near-duplicate

        Assert.True(tiny < 70,       $"at 64 B the one-byte-diff pair scored {tiny}; expected capped below 70");
        Assert.True(large >= 70,     $"at 4096 B the same pair scored {large}; expected above the 70 threshold");
        Assert.True(large > tiny + 40, $"similarity should rise sharply with size (tiny={tiny}, large={large})");
    }

    // The same point kept on-theme with EICAR: a large file built by chaining the whitespace variants, vs the same
    // chain with two blocks mutated, is matched as a near-duplicate (score >= 70) — unlike the 68-byte solo pair.
    // (A *canonical* chain — one block repeated — is deliberately NOT used: perfectly periodic content gives ssdeep
    // a degenerate hash. Cycling the five variants is non-degenerate, so the comparison is meaningful.)
    [Fact]
    public void Large_eicar_chain_is_matched_as_a_near_duplicate()
    {
        var all = EicarVariants.All();
        byte[] Chain(Func<int, int> pick)
        {
            var buf = new List<byte>();
            for (var i = 0; i < 64; i++) { buf.AddRange(all[pick(i)]); buf.Add((byte)'\n'); }
            return [.. buf];
        }

        var chainA = Chain(i => i % all.Count);                                                   // cycle all 5 forms
        var chainB = Chain(i => (i is 10 or 40) ? (i % all.Count + 1) % all.Count : i % all.Count); // 2 blocks swapped

        var similarity = SSDEEP.NET.Comparer.Compare(
            SsdeepDetector.ComputeHash(chainA)!, SsdeepDetector.ComputeHash(chainB)!);

        Assert.True(similarity >= 70, $"large EICAR chain near-duplicate scored {similarity}; expected above 70");
    }

    // Order-sensitivity: if the DB holds A||B||C and the file is B||A||C (same blocks, two swapped), ssdeep still
    // recognizes the near-duplicate — it scores far above an unrelated file but below an identical one. Fuzzy
    // hashing degrades gracefully under block reordering (here it lands right around the 70 threshold) rather than
    // collapsing to zero the way an exact hash would. Distinct sizable blocks are used because EICAR variants differ
    // only by whitespace, so shuffling them would be a trivial no-op. Observed reordered scores: ~66-72.
    [Fact]
    public void Ssdeep_partially_survives_block_reordering()
    {
        static byte[] Block(int seed) { var b = new byte[1024]; new Random(seed).NextBytes(b); return b; }
        static byte[] Cat(params byte[][] parts) { var buf = new List<byte>(); foreach (var p in parts) buf.AddRange(p); return [.. buf]; }
        int Sim(byte[] x, byte[] y) => SSDEEP.NET.Comparer.Compare(SsdeepDetector.ComputeHash(x)!, SsdeepDetector.ComputeHash(y)!);

        byte[] a = Block(1), b = Block(2), c = Block(3);
        var sig = Cat(a, b, c);

        var identical  = Sim(sig, Cat(a, b, c));                    // perfect match
        var reordered  = Sim(sig, Cat(b, a, c));                    // same blocks, two swapped
        var unrelated  = Sim(sig, Cat(Block(7), Block(8), Block(9)));

        Assert.Equal(100, identical);
        Assert.InRange(reordered, 40, 95);                          // recognizably similar, not a perfect match
        Assert.True(reordered > unrelated + 40, $"reordered={reordered} should sit well above unrelated={unrelated}");
    }

    // The EICAR-carrier design that powers the staircase's "fuzzy catches some variants" step: the reference's
    // ssdeep matches its MILD variants above the 70 threshold (fuzzy catches them) but NOT its HEAVY variants
    // (fuzzy misses), while every carrier embeds the EICAR string so YARA catches all of them. In memory, so the
    // EICAR-bearing carriers never touch disk here (Defender-safe).
    [Fact]
    public void Eicar_carrier_mild_variants_match_reference_but_heavy_do_not()
    {
        var eicar = EicarVariants.Canonical();
        var referenceHash = SsdeepDetector.ComputeHash(EicarCarrier.Reference())!;
        int SimToRef(byte[] f) => SSDEEP.NET.Comparer.Compare(referenceHash, SsdeepDetector.ComputeHash(f)!);

        foreach (var mild in EicarCarrier.MildVariants())
        {
            Assert.True(Contains(mild, eicar), "mild carrier must embed the EICAR string (for YARA)");
            Assert.True(SimToRef(mild) >= 70, $"mild variant scored {SimToRef(mild)}; expected fuzzy to catch it (>= 70)");
        }

        foreach (var heavy in EicarCarrier.HeavyVariants())
        {
            Assert.True(Contains(heavy, eicar), "heavy carrier must still embed the EICAR string (for YARA)");
            Assert.True(SimToRef(heavy) < 70, $"heavy variant scored {SimToRef(heavy)}; expected fuzzy to miss it (< 70)");
        }
    }

    // Does byte sequence contain the needle as a contiguous subsequence?
    private static bool Contains(byte[] haystack, byte[] needle)
    {
        for (var i = 0; i + needle.Length <= haystack.Length; i++)
        {
            var match = true;
            for (var j = 0; j < needle.Length; j++)
                if (haystack[i + j] != needle[j]) { match = false; break; }
            if (match) return true;
        }
        return false;
    }
}
