# SWAV — implementation notes: ssdeep, YARA, EMBER, Generator (temporary)

> **Scope:** a focused read of *how four pieces are built*, for a reviewer who has already been through the rest (the two-tier/log-odds core, the signature detector, the services, the dynamic stubs). This covers only the ssdeep detector, the YARA detector, the EMBER classifier, and the corpus Generator — at the level of what the code actually does and why. Delete this file when the review is done.
>
> Shared contract (recap, one line): every static detector implements `IStaticDetector.Analyze` and returns a `DetectorVerdict` that is either **`Definitive`** (match *is* proof) or **`Probabilistic`** (a soft `P(malicious)`). ssdeep and YARA are definitive; EMBER is probabilistic by default. The static pipeline is **synchronous** (detectors run serially per sample, samples serially) — async was removed because nothing overlapped; `CancellationToken` is still threaded through for Ctrl-C. (The *dynamic* stage stays async by nature — streamed verdicts over TCP.)

---

## 1. ssdeep — [SsdeepDetector.cs](src/SWAV.Core/Detectors/Static/SsdeepDetector.cs)

Fuzzy (context-triggered piecewise) hashing: hash the sample, compare it against a database of known-bad fuzzy hashes, hit if the best similarity ≥ threshold.

**Construction & state**
- `SsdeepDetector(string fuzzyDatabasePath, int similarityThreshold = 70)`. The `70` is the hit line (ssdeep's 0–100 scale).
- The DB is loaded through `Lazy<IReadOnlyList<string>>` → `LoadDatabase` only reads the file **once, on first scan**, not at construction. `LoadDatabase` trims lines, skips blanks and `#` comments, and **returns `[]` for a missing file** — a missing DB degrades to "nothing matches" rather than throwing.

**The scan loop (`Analyze`)**
1. Missing file → `Definitive(false)`.
2. Compute the sample's hash inline via `ComputeHash(sample.Path)`. Empty hash → `Definitive(false)`.
3. Walk the known-bad list tracking `best`, and **early-break the moment `best >= threshold`** — once it's a hit, remaining comparisons can't change the verdict.
4. Return `Definitive(Name, best >= threshold)`.

**The one subtlety worth your attention — the `Similarity` local function:**
```csharp
static int Similarity(string a, string b)
{
    try { return Comparer.Compare(a, b); }
    catch { return 0; }
}
```
ssdeep only compares hashes whose **block sizes** are within one step of each other; SSDEEP.NET *throws* when they're too far apart (e.g. a tiny file vs a large one). Semantically that exception means "these aren't similar," so we swallow it to `0`. Without this `try/catch`, a size-mismatched pair would crash the scan instead of scoring as a non-match. This was a real bug before it was wrapped.

**The static `ComputeHash` overloads** — `ComputeHash(string path)` and `ComputeHash(byte[] bytes)` (returns `null` if the buffer is too small to hash). These are used two ways: (a) by `Program.cs` to seed the carrier-reference hash into `fuzzy.txt`, and (b) by the evidence tests to hash in memory so EICAR never touches disk. Both call `Hasher.HashBuffer(bytes, bytes.Length, FuzzyHashMode.None)` — `Hasher` is the SSDEEP.NET type (that decompiled file you saw).

**The implementation detail that drives the whole corpus design:** ssdeep **caps its score for inputs below its block-size floor**. The 68-byte raw EICAR variants therefore score ~18/100 and are *missed*, even though they're near-identical. This is a size effect, not a content limit — proven by the evidence tests below. It's the entire reason the Generator ships 3 KB *carriers* (§4): give ssdeep enough bytes and near-duplicate detection starts working.

**Evidence tests** in [EicarGeneratorTests.cs](tests/SWAV.Generator.Tests/Generators/EicarGeneratorTests.cs) (all in-memory, Defender-safe):
- `Fuzzy_hashing_cannot_catch_eicar_variants` — raw variants score <70 (observed 18), InRange(1,40).
- `Ssdeep_cap_is_a_size_effect_not_a_content_limit` — one fixed byte difference, score climbs 26→99 as length grows 64B→4096B.
- `Large_eicar_chain_is_matched_as_a_near_duplicate` / `Ssdeep_partially_survives_block_reordering` — above the floor, near-dupes and block-reorders score ≥70 / degrade gracefully.
- `Eicar_carrier_mild_variants_match_reference_but_heavy_do_not` — the carrier design contract.

---

## 2. YARA — [YaraDetector.cs](src/SWAV.Core/Detectors/Static/YaraDetector.cs) + [YaraRuleset.cs](src/SWAV.Core/Detectors/Static/YaraRuleset.cs)

Real pattern matching via **libyara** (the `dnYara` binding — this is the native dependency behind that MSB3246 build warning). Matches a content pattern *anywhere in the bytes, at any size*, so it catches what both exact and fuzzy hashing structurally miss.

**Lifecycle (the important part).** The detector compiles the ruleset **once, in the constructor**, and holds three disposable libyara objects for the whole run:
- `YaraContext` — libyara keeps **global process state**; this context must outlive every scan, so it lives as long as the detector.
- `CompiledRules` — the compiled `.yar`.
- `Scanner` — reused across samples.

The class is `IDisposable` and tears all three down in `Dispose()`. If the rules file doesn't exist, the constructor **returns early leaving all three null**, and `Analyze` degrades to `Definitive(false)` — same missing-input philosophy as ssdeep.

**One deliberate choice:** it reads the file text and calls `compiler.AddRuleString(File.ReadAllText(rulesPath))` rather than `AddRuleFile`. `AddRuleFile` holds the `.yar` **open** for libyara's lifetime; reading it into a string first avoids locking the file (which matters because `YaraRuleset.WriteDefault` generates that file at runtime).

**`Analyze`** is plain synchronous work: `scanner.ScanFile(path, rules)`, hit iff `matches.Count > 0`. No partial scoring — a rule either fires or it doesn't.

**The ruleset generator — [YaraRuleset.cs](src/SWAV.Core/Detectors/Static/YaraRuleset.cs):** rules are **written at runtime, not committed**, for one reason: the EICAR rule embeds the literal EICAR string, which Defender would quarantine if it sat in the repo. So the canonical EICAR is stored **base64** and decoded only when writing, into the Defender-excluded `data/` tree. Note the escaping step — `eicar.Replace("\\", "\\\\").Replace("\"", "\\\"")` — because EICAR contains a backslash and goes inside a YARA double-quoted string literal. Two rules are emitted:
- `EICAR_Test_File` — `condition: $eicar` (the string anywhere).
- `SWAV_Packed_Container` — `$magic = "SWAVPK01"` with `condition: $magic at 0` (the packer container's magic, **only at offset 0**).

---

## 3. EMBER — [EmberDetector.cs](src/SWAV.Core/Detectors/Static/EmberDetector.cs) + [Ember/](src/SWAV.Core/Detectors/Static/Ember/)

A LightGBM classifier over byte-level PE features. The one thing to understand here is that **the same class is both a soft scorer and a hard decider**, selected by a constructor parameter.

**The pivotal parameter — `EmberDetector(string modelPath, double? deciderThreshold = null)`:**
- `deciderThreshold is null` (default) → reports `Probabilistic(Name, probability)`. It **never convicts**; its probability becomes the prior the dynamic stage starts from.
- `deciderThreshold is double threshold` → reports `Definitive(Name, probability >= threshold)`. This mode exists **only to demonstrate its own cost**: the `+ EMBER (decider)` staircase row false-positives on the benign inert packer twins (FPR 0.200), which is the empirical argument for keeping it soft.
- **Model loaded lazily** (`Lazy<EmberModel?>`): `File.Exists(modelPath) ? Load : null`. If there's no trained model the detector **abstains** — `Probabilistic(0.5)` in scorer mode (neutral, moves the log-odds by nothing) or `Definitive(false)` in decider mode — so the pipeline runs before the model is built.

**The pipeline (three files):**

- **[EmberFeatures.cs](src/SWAV.Core/Detectors/Static/Ember/EmberFeatures.cs)** — the 512-float vector: a 256-bin **byte histogram** + a 256-bin **byte-entropy histogram**, each normalised by its own sum. The whole point of this file is **train/inference parity without LIEF or Python**:
  - `Extract(byte[])` — inference path, straight from a PE's raw bytes.
  - `FromRawCounts(histogram, byteEntropy)` — training path, reads EMBER's precomputed raw counts.
  - Both funnel through the same `Combine`/`Normalize`, so the features match exactly.
  - `ByteEntropyCounts` is the careful bit: slide a 2048-byte window (step 1024), take the 16-bin high-nibble histogram, derive a coarse entropy bin [0,15], and accumulate into a 16×16 grid flattened to 256 — a direct port of `ember.features.ByteEntropyHistogram` (comments mark the scaling: `h *= 2.0`, `bin = (int)(h*2.0)`, clamp to 15). SWAV uses only these two LIEF-free groups; the full EMBER header/section/import groups need a PE parser and are out of scope.

- **[EmberModel.cs](src/SWAV.Core/Detectors/Static/Ember/EmberModel.cs)** — ML.NET LightGBM binary classifier.
  - `Train(rows, modelPath, testFraction=0.2)` — `TrainTestSplit` (seeded), `LightGbm`, evaluate on the test set, save the `.zip`, return `Metrics` (accuracy / AUC / F1 / row counts).
  - `Load` / `PredictProbability(float[])` — inference. Note `MLContext(seed:1)` for reproducibility, and the **`_engineLock`**: `PredictionEngine` is *not thread-safe*, so every `Predict` is serialised. Relevant because `scan` could analyse samples concurrently.

- **[EmberDataset.cs](src/SWAV.Core/Detectors/Static/Ember/EmberDataset.cs)** — reads EMBER's raw-feature **JSONL** (one object per line: `histogram`, `byteentropy`, `label`). It **skips unlabelled rows** (`label == -1`) and any row whose arrays aren't length 256, and builds each `Row` through `EmberFeatures.FromRawCounts` — i.e. the exact same normalisation inference uses. `maxRows` lets the setup script cap how much of the 900k-row dataset to train on.

**The takeaway it's built to show:** EMBER scores the malicious self-extracting packer and its benign inert twin *identically* (same bytes on disk → same features). It suspects without separating — exactly why it belongs in the soft tier, not as a decider.

---

## 4. The Generator — the corpus SWAV is scored against

The detectors are only as interesting as the samples. The Generator is a small routing core plus a set of sample families and a shared compilation layer.

### 4a. The routing core — [GeneratorService.cs](src/SWAV.Generator/GeneratorService.cs)

Knows *nothing* about any technique; it just wipes, splits, runs, and records.
- **Wipes `outputDirectory` wholesale at the start of every run** (`Directory.Delete(recursive)`), so a corpus is always a clean rebuild with no orphans from a removed generator. Safe because the output tree holds only generated artifacts — detector *inputs* (YARA rules, EMBER model) live outside it.
- Layout: `samples/negative/`, `samples/positive/`, `dummies/`, `manifest.json`. **Dummies are generated first** so file-touching positives have decoy targets.
- **Count splitting — `SplitEvenly(total, parts)`** (public, unit-tested): `total/parts` each, remainder handed to the earliest generators. `negativeCount`/`positiveCount` default to 20 each; a generator handed `0` is skipped.
- `RunCategoryAsync` filters generators by `Category`, splits the count across them, and records **provenance** `(Sample, generatorName)` for the manifest.
- **Manifest** — relative paths with forward slashes (portable, clean diffs), `{ path, malicious, generator }` per sample, written indented.

### 4b. The compilation layer (shared by every compiled sample)

- **[CodeCompiler.cs](src/SWAV.Generator/Compilation/CodeCompiler.cs)** — compiles a C# source string into a **real framework-dependent managed PE** (`.exe` + `.runtimeconfig.json`) by shelling out to the SDK's bundled Roslyn `csc.dll`. No NuGet, no native toolchain — the sample is a genuine PE the static detectors can analyse and that runs under `dotnet sample.exe` in the sandbox.
  - **Toolchain is discovered from the running runtime** (walks up from `typeof(object).Assembly.Location` to the dotnet root, finds the latest-versioned `csc.dll` and ref pack), so it tracks whatever SDK built it instead of hard-coding a version. Falls back to live runtime assemblies if the ref pack isn't installed.
  - **`/deterministic` is the load-bearing flag:** without it csc stamps a random MVID + build timestamp, so identical source would produce different bytes each run and break seed-determinism. This is what makes "same seed → same corpus bytes" actually true.
- **[CompiledSampleGenerator.cs](src/SWAV.Generator/Generators/CompiledSampleGenerator.cs)** — base class for "one compiled program per sample," with a deliberate **two-phase** design:
  1. **Build all sources sequentially** from the seeded `Random` → determinism independent of scheduling.
  2. **Compile concurrently** (`Parallel.ForEachAsync`, bounded to `ProcessorCount`) → csc dominates runtime and compiles are independent.
  Results are re-ordered by index, so completion order never leaks into the corpus. A leaf supplies only `FileStem`, `IsMalicious`, and `BuildSource(Random)`.

### 4c. The sample families

**Raw EICAR** — [EicarVariants.cs](src/SWAV.Generator/Generators/Positive/EicarVariants.cs) + [EicarGenerator.cs](src/SWAV.Generator/Generators/Positive/EicarGenerator.cs).
- `EicarVariants`: canonical 68-byte string (stored **base64** so the literal never sits contiguously in our assembly) + the spec-permitted trailing-whitespace forms (`\r\n`, `\n`, spaces, tab-mix). The whitespace forms are the detectable test file but differ byte-for-byte — exact hash misses, content match catches.
- `EicarGenerator`: writes one variant per `.com` file, rotating by `i % variants.Count`. Accepts an injected variant list so **tests pass harmless stand-ins** instead of real EICAR. This is the cherry-pick that drives the staircase: the signature DB is seeded with **only** the canonical hash.

**EICAR carriers** — [EicarCarrier.cs](src/SWAV.Generator/Generators/Positive/EicarCarrier.cs) + [EicarCarrierGenerator.cs](src/SWAV.Generator/Generators/Positive/EicarCarrierGenerator.cs). **This is what makes the fuzzy staircase step real** (tied directly to the ssdeep floor in §1):
- `BodyLength = 3000` of **deterministic high-entropy** filler (`new Random(seed).NextBytes` — high entropy so ssdeep doesn't degenerate the way repeated content would), with EICAR `Embed`ded at the midpoint.
- `Reference()` (seed 100) is the file whose ssdeep gets seeded into `fuzzy.txt`.
- `MildVariants()` = `Flip(Reference(), 10/18)` — a handful of bytes XORed at `(i*37+5) % len`; score ~75–85, **≥70 so fuzzy catches** them though their SHA-256 differs.
- `HeavyVariants()` = a different body (seed 200; and a half-reversed splice) still embedding EICAR; score ~0, **<70 so fuzzy misses** — but YARA still matches the embedded string.
- The generator orders the family `[ref, mild, heavy, mild, heavy]` so even a small requested count yields one of each tier and the demonstration stays intact.

**Packers (two flavours — the static-evasion story):**
- **[PackerGenerator.cs](src/SWAV.Generator/Generators/Positive/PackerGenerator.cs)** — a *byte container*, not a program: `8-byte magic "SWAVPK01" | 4-byte LE length | XOR(Deflate(payload), key)`. High-entropy, so exact/signature matching fails — but the `$magic at 0` YARA rule catches it. `Pack`/`Unpack` round-trip (XOR is its own inverse), asserted by tests. Payload is an inert EICAR variant.
- **[SelfExtractingPackerGenerator.cs](src/SWAV.Generator/Generators/Positive/SelfExtractingPackerGenerator.cs)** — the real showcase. Compiles a suspicious-behaviour payload, `Deflate`+XOR+base64's it via [Packing.cs](src/SWAV.Generator/Generators/Packing.cs), and embeds the blob inside a **freshly compiled C# stub**. On disk the payload's code/strings are gone and there's **no magic header**, so all three definitive detectors find nothing — it passes the static stage. At runtime the stub decodes → inflates → **drops the payload to a temp dir and spawns it as a child process**. Malice exists only at runtime.

**The planted trap — [InertPackerGenerator.cs](src/SWAV.Generator/Generators/Negative/InertPackerGenerator.cs)** (category **Negative**): the **static twin** of the self-extracting packer. It packs a *genuine malicious payload* with the **identical** `Deflate`+XOR+base64 container (shared [Packing.cs](src/SWAV.Generator/Generators/Packing.cs) guarantees byte-identical container shape), so on disk it's indistinguishable from the positive. The only difference is the stub tail: it **inflates to memory and discards** — `Console.WriteLine($"unpacked {output.Length} bytes (not executed)")` — never writes, never spawns. This is the false-positive stress test: EMBER's entropy convicts it; it's genuinely benign (possessing packed malware ≠ running it). **Only dynamic analysis can draw the line** — which is why static *defers* rather than convicts.

**The shared payloads — [SuspiciousBehaviors.cs](src/SWAV.Generator/Generators/SuspiciousBehaviors.cs):** three harmless-but-suspicious-looking C# programs, defined once and reused by both the self-extracting packer (hidden) and the hard negatives (in the open):
- `PowerShellSpawn` — launches `powershell` to echo a token.
- `FileChurn` — rapid create/append/delete in a temp dir (ransomware-ish I/O pattern).
- `LoopbackBeacon` — opens a short-lived `TcpListener` on `127.0.0.1` (C2-ish).
Each template has a seeded per-sample constant (`__TOKEN__`/`__TAG__`/`__PORT__`…) so samples differ on disk without changing behaviour. All three are contained (temp dirs, loopback only, self-cleaning).

---

## Aside — the decompiled `Hasher.cs` you'll hit when you F12 into `ssdeep`

Not SWAV code, but you *will* trip over it reviewing §1, so it's worth knowing what it is. Go-to-Definition (F12) on anything from `SSDEEP.NET` (e.g. `Hasher.HashBuffer`) opens a file like `…\Temp\MetadataAsSource\…\Hasher.cs` — reconstructed C#, not the library's real source.

**Why ILSpy is involved at all.** `SSDEEP.NET` ships as a **compiled DLL with no source and no symbols** (no PDB, no Source Link) — its NuGet package is just `lib/netstandard2.0/SSDEEP.NET.dll`. When you ask to navigate to a type defined there, the C# tooling (Roslyn's **"Metadata as Source"** feature, driven by C# Dev Kit / OmniSharp) has nothing to show you. Rather than a bare metadata stub, modern tooling embeds the **ILSpy decompiler engine** (`ICSharpCode.Decompiler`, named in the file's header region) to turn the assembly's IL back into readable C#, writes it to a temp file, and opens *that*. So ILSpy isn't something this project uses — it's your editor filling in source it doesn't have for a third-party dependency.

**The `#if false // Decompilation log` block at the bottom** (the lines you selected):
```
#if false // Decompilation log
'186' items in cache
------------------
Resolve: 'netstandard, Version=2.0.0.0, …'
Found single assembly: 'netstandard, Version=2.1.0.0, …'
WARN: Version mismatch. Expected: '2.0.0.0', Got: '2.1.0.0'
Load from: 'C:\Program Files\dotnet\packs\Microsoft.NETCore.App.Ref\10.0.15\ref\net10.0\netstandard.dll'
------------------
#endif
```
This is ILSpy's **diagnostic trace of how it resolved the DLL's dependencies** in order to decompile it accurately, appended to the bottom of the generated file:
- **Why it's wrapped in `#if false … #endif`:** the log is free-form prose, not compilable C#. `#if false` is a preprocessor condition that is *always* false, so the compiler skips the entire block — it's the decompiler's way of parking human-readable notes inside a `.cs` file without breaking it. (Same family as the `#region` marker at the top; neither affects compilation.)
- **What the lines mean:** to decompile `SSDEEP.NET.dll` (which targets `netstandard2.0`), ILSpy had to load the assemblies it references. `'186' items in cache` = assemblies it already had resolved. It then **resolved `netstandard` 2.0.0.0** (what the DLL asks for) but **found 2.1.0.0** — the only `netstandard` facade present in your installed **.NET 10 reference pack** (`Microsoft.NETCore.App.Ref\10.0.15`), hence the `WARN: Version mismatch`.
- **Is the warning a problem?** No. `netstandard` 2.1 is a superset of 2.0, so it satisfies every reference 2.0 needed; ILSpy loads it and just notes the substitution. It's a decompiler-time resolution detail, completely separate from SWAV's own build (and unrelated to the `MSB3246`/`libyara` build warning, which is about the YARA native DLL, not this).

**Bottom line:** it's a read-only, auto-generated, throwaway artifact — not part of the repo, the build, or git. Close the tab and move on; the real `ssdeep` logic under review is the thin `SsdeepDetector` wrapper in §1, not this reconstruction of the library it calls.
