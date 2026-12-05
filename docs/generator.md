# SWAV.Generator — a primer

`SWAV.Generator` builds the labelled evaluation corpus SWAV is scored against: benign samples (negatives), malicious samples (positives), and the decoy documents the file-touching positives operate on. It is a class library over `SWAV.Core` (for the `Sample` model), driven today by `SWAV.Host`'s entry point.

Most samples are **standalone compiled programs**. The build machine has no native toolchain, only the .NET SDK, so these are **managed PEs** compiled from C# through the SDK's bundled Roslyn (`csc`) — no NuGet dependency, no native compiler. Static detectors read the PE bytes; dynamic detectors run the sample under `dotnet sample.exe` in the sandbox. The exceptions are the data-only positives — the EICAR files (raw test string), the EICAR carriers (EICAR inside a byte body), and the `SWAVPK01` packer containers (a byte blob) — which need no code to serve their static-detection purpose.

On disk a corpus looks like:

```
data/
├── generated/          ← generated each run, wiped first, gitignored
│   ├── samples/negative/   benign .exe
│   ├── samples/positive/   malicious .exe / .bin
│   ├── dummies/            decoy .docx / .xlsx
│   └── manifest.json       { path, malicious, generator } per sample
├── signatures/         committed inputs: YARA ruleset, hash DBs
└── EMBER/              EMBER subset + trained model
```

Only `data/generated/` is produced by the generator (and is wiped and rebuilt on every run); the detector inputs under `data/signatures/` and `data/EMBER/` sit outside it and are never touched.

## 1. High-level design

Each artifact type and the class that produces it:

| Artifact | Category · label | Produced by | How it's made |
|---|---|---|---|
| Trivial harmless program (`benign_NN.exe`) | Negative · benign | `SimpleBenignGenerator` | compiled C# (arithmetic + print) |
| PowerShell launcher (`ps_spawn_NN.exe`) | Negative · benign | `PowerShellSpawnerGenerator` | compiled C#; spawns `powershell` with a harmless command |
| File-churn program (`churn_NN.exe`) | Negative · benign | `FileChurnGenerator` | compiled C#; create/modify/delete in a private temp dir |
| Loopback beacon (`beacon_NN.exe`) | Negative · benign | `LoopbackBeaconGenerator` | compiled C#; opens a `127.0.0.1` listener briefly |
| Inert packer (`inertpack_NN.exe`) | Negative · benign | `InertPackerGenerator` | compiled stub packing a *real malicious* payload with the same container as the self-extracting packer, but unpacks it to memory and discards it — never runs it |
| EICAR file (`eicar_NN.com`) | Positive · malicious | `EicarGenerator` | the canonical EICAR test string, or one of its whitespace variants, written verbatim |
| EICAR carrier (`carrier_{ref,mild,heavy}_NN.com`) | Positive · malicious | `EicarCarrierGenerator` | EICAR embedded in a ~3 KB body, at graded distances from a seeded reference: *mild* variants fuzzy-hashing catches, *heavy* variants it misses (both caught by YARA on the string) |
| Packed payload (`packed_NN.bin`) | Positive · malicious | `PackerGenerator` | `Deflate` + XOR container of its own payload |
| Self-extracting packer (`sxpacked_NN.exe`) | Positive · malicious | `SelfExtractingPackerGenerator` | compiled stub embedding a compressed+obfuscated suspicious-behaviour payload it drops and spawns at runtime |
| Ransomware (`.exe`) | Positive · malicious | `RansomwareGenerator` | **stub** — author & vet in a sandbox |
| Decoy document (`*.docx`) | decoy | `DocxGenerator` | hand-written OOXML package |
| Decoy spreadsheet (`*.xlsx`) | decoy | `XlsxGenerator` | hand-written OOXML package |

Everything is sequenced by **`GeneratorService`**, built on shared infrastructure: **`CodeCompiler`** (C# → PE), **`CompiledSampleGenerator`** (base for the compiled leaves), **`EicarVariants`** and **`MinimalOoxml`** (helpers).

The hard negatives are the **false-positive stress test**: they raise a suspicious signal while doing no harm, so a good engine flags the pattern without convicting. `ps_spawn`/`churn`/`beacon` raise *behavioural* signals (spawn PowerShell, ransomware-like file access, a listening socket). `inertpack` raises a *static* one: it is a byte-for-byte-shaped twin of the malicious self-extracting packer — same high-entropy packed blob — yet it never executes its payload. EMBER scores the two packers identically (it cannot tell them apart on disk), which is exactly why the static stage treats EMBER as a soft prior and defers rather than convicting; see `docs/static.md`.

## 2. Component by component

**`GeneratorService`** — the orchestrator. **Wipes the output directory first** (so a run never leaves orphaned samples from a since-removed generator), recreates the layout, generates decoys first, then runs each category: `negativeCount`/`positiveCount` are split as evenly as possible across that category's generators (`SplitEvenly`, remainder to the earliest), and each generator is asked for its share. Writes `manifest.json` and returns the corpus. Defaults are 20/20 samples and 10 decoys per type.

**`ISampleGenerator`** — one technique per implementation: `Name`, `Category`, and `GenerateAsync(outputDirectory, count, ct)`. Generators are **standalone** — each builds from scratch, so order doesn't matter. **`IDummyFileGenerator`** is the decoy equivalent (`Extension`, `GenerateAsync(directory, count, ct)`). **`SampleCategory`** (`Negative`/`Positive`) fixes both output routing and the ground-truth label.

**`CodeCompiler`** — compiles a C# source string into a runnable PE by invoking the SDK's `csc.dll` as a child `dotnet` process. Paths (csc, the reference pack, the runtime version) are discovered from the running runtime, not hard-coded; it also emits the `.runtimeconfig.json` (with `rollForward: LatestMinor`) so the sample runs against whatever matching runtime the sandbox has. Compilation is `/deterministic`, so identical source yields byte-identical PEs (re-running the generator reproduces the corpus). A non-zero exit throws with the compiler output.

**`CompiledSampleGenerator`** — abstract base for the compiled leaves; a leaf supplies only `FileStem`, `IsMalicious`, and `BuildSource(Random)`. It runs in **two phases**: phase 1 builds every sample's source *sequentially* from the seeded `Random` (so a given seed always yields the same corpus), then phase 2 compiles them *concurrently* via `Parallel.ForEachAsync` bounded to the core count — compilation dominates the runtime and the compiles are independent. Results are returned in index order regardless of completion order.

**`InlineSampleGenerator` / `InlineSamples`** — the one-off authoring path. A generator leaf is the right home for a *technique* (a family of samples, varied by seed); for a single hand-written sample you don't need a class at all. Add an `InlineSampleGenerator(compiler, name, malicious, source)` to the list in **`InlineSamples.All`** and it is compiled and wired exactly like the generator-produced samples — same Roslyn path, `.cs` retained beside the PE, a manifest entry, straight into the static scan and the dynamic sandbox batch. The `source` is an ordinary top-level-statements program (the same shape the leaves emit); category (positive/negative) and file stem are derived from the name and the label, so there is nothing else to fill in. Unlike a generator leaf, an inline sample ignores `GeneratorService`'s split share and emits exactly its own count (default 1, since it is one specific program). A malicious inline sample is a live payload — the static stage only compiles and inspects it, but the dynamic stage **runs** it in the sandbox, so author it accordingly.

**Negative leaves** (`SimpleBenign`, `PowerShellSpawner`, `FileChurn`, `LoopbackBeacon`) — each is a one-line `BuildSource`. `SimpleBenign` inlines a trivial arithmetic/print program; the other three delegate to the matching `SuspiciousBehaviors` template (so the behaviour has a single definition, shared with the packer). That's the whole leaf.

**`EicarVariants`** — the canonical EICAR test string plus its spec-permitted trailing-whitespace variants. Stored base64 so the literal never sits contiguously in our own assembly (which Defender would quarantine); decoded only at generation time. `Canonical()` is the exact form whose published SHA-256 seeds the signature DB; `All()` adds the variants.

**`EicarCarrier`** — EICAR embedded in a ~3 KB deterministic pseudo-random body, so the file is large enough for fuzzy hashing to operate (the raw 68-byte EICAR is below ssdeep's block-size floor — see `docs/results.md`). `Reference()` is the file whose ssdeep is seeded; `MildVariants()` differ by a few flipped bytes (ssdeep ≥ 70, fuzzy **catches**); `HeavyVariants()` use a different body (ssdeep < 70, fuzzy **misses**) but still embed EICAR, so YARA catches them. This family is what lets the staircase demonstrate fuzzy hashing catching *some* variants exact hashing missed.

**`EicarGenerator`** — the simplest generator by design: it writes an EICAR variant **verbatim** to each `eicar_NN.com` file, rotating through `EicarVariants.All()` by index. No compilation, no wrapper — the whole file *is* the EICAR string. This is what makes the staircase's exact-vs-fuzzy lesson concrete: because only the **canonical** EICAR hash is in the signature DB, the exact signature catches the canonical files and misses every whitespace variant (one byte changes the hash), while YARA (content) still catches them on the string. Fuzzy hashing *cannot* rescue these raw variants — at 68 bytes they fall below ssdeep's block-size floor and score ~18/100 (that is precisely why `EicarCarrier` exists: it embeds EICAR in a ~3 KB body so fuzzy hashing has enough to work with; see `docs/results.md`). The deliberate cherry-pick is called out in the file itself — understanding *why* that one byte defeats a signature is the point. *(These files are the real, inert EICAR string, so real-time AV quarantines them unless `data/` is Defender-excluded — see `docs/static.md`.)*

**`PackerGenerator`** — not compiled; it `Pack`s its own payload (an EICAR variant) into a self-describing container — `8-byte magic | 4-byte LE length | XOR(Deflate(payload), key)`. The bytes no longer match a signature or exact hash and entropy climbs: a first **static-evasion test**. `Unpack` round-trips it (asserted by tests, and a reference for a future unpacker). The fixed `SWAVPK01` magic is itself a YARA target, so this container is *caught* statically — it isolates the compression/XOR step from the harder problem the next generator tackles.

**`SelfExtractingPackerGenerator`** — the real static-evasion showcase, and the bridge to dynamic analysis. For each sample it compiles a suspicious-behaviour payload (reusing `SuspiciousBehaviors`, the same templates the hard negatives run in the open), `Deflate`+XORs it, base64-encodes the blob, and embeds it in a second C# **stub** that it compiles to a runnable `sxpacked_NN.exe`. On disk the payload's code, strings and the container magic are all gone, so **signature, ssdeep and YARA find nothing to match**. At runtime the stub reverses the chain — decode → de-XOR → inflate → drop `payload.exe` + its runtimeconfig to a temp dir → launch it as a **child process** — so the malicious behaviour only exists while running, where a dynamic detector can see it. (In the current corpus the three signature-based detectors are indeed evaded; EMBER's byte-histogram/entropy features react to the high-entropy embedded blob, but only as a soft prior — it scores this packer and the benign inert packer the same, so it suspects without separating. See `docs/static.md`.)

**`InertPackerGenerator`** — the hard-negative twin of the self-extracting packer, and the sharpest case for dynamic analysis. It packs a *genuinely malicious* payload (a compiled suspicious-behaviour program) with the **same `Packing` container**, so on disk it is a static twin of a `sxpacked_*` positive: same high-entropy blob, no magic, no cleartext strings. The only difference is the stub's tail — it inflates the payload **to memory and discards it** (prints the byte count and exits), never writing or spawning it. Possessing packed malware is not executing it, so the sample is honestly labelled benign. Because it is statically indistinguishable from the positive packer, any detector that relies on byte statistics scores it the same: EMBER gives it an elevated prior equal to the malicious packer's, so the static stage (which treats EMBER as a soft prior, not a verdict) correctly refuses to convict on that signal alone. It is the corpus's planted **can't-tell-statically** case — the one dynamic analysis has to resolve.

**`Packing`** — the one pack transform both packers share: `payload → base64(XOR(Deflate(payload), key))`, plus the decode/inflate stub preamble. Sharing it is what *guarantees* the positive (`SelfExtractingPackerGenerator`) and the negative (`InertPackerGenerator`) emit the same kind of container, so the only thing that can distinguish them is runtime behaviour, not bytes. Each generator appends its own stub tail (spawn vs. discard).

**`SuspiciousBehaviors`** — the shared library of suspicious-but-harmless behaviours (`PowerShellSpawn`, `FileChurn`, `LoopbackBeacon`), each a `Func<Random, string>` building a compilable C# program with per-sample constants substituted. Used in three places: the hard-negative leaves run them *in the open*, the self-extracting packer *hides and runs* one, and the inert packer *hides but never runs* one — so each negative/positive contrast turns on a single variable (concealment, or execution) while the behaviour stays fixed.

**`RansomwareGenerator`** — contract-only stub that throws. Live destructive code is the author's to write and vet against real decoy-directory guard rails; the contract is in place so it drops into the pipeline later untouched.

**`DocxGenerator` / `XlsxGenerator` / `MinimalOoxml`** — the decoys. An `.docx`/`.xlsx` is an **OPC package** (a ZIP of fixed XML parts); `MinimalOoxml` writes the minimum Word/Excel require. Content is seeded (reproducible) and each paragraph/row carries a seeded high-entropy hex token so the files don't compress to near-nothing — they land at realistic sizes (docx ~8 KB, xlsx ~20 KB).

## 3. Notable C# features used

| Feature | Where | Why |
|---|---|---|
| Primary constructors | `GeneratorService`, `CompiledSampleGenerator`, `DocxGenerator` | ctor params become fields with no boilerplate |
| Records (positional) | `Sample`, `GeneratorService.ManifestEntry` | value-type data holders; `[property: JsonPropertyName]` on positional params |
| Collection expressions + spreads | `[.. sampleGenerators]`, `EicarVariants.All()` (`[.. c, (byte)'\r']`) | build read-only lists and concatenate byte arrays tersely |
| Raw string literals | the compiled-program templates; `CodeCompiler`'s runtimeconfig (`$$"""…"""`) | embed C#/JSON verbatim without escaping |
| UTF-8 string literals (`u8`) | `"MZ"u8`, `"SWAVPK01"u8.ToArray()` | compile-time `byte[]` for magic/headers |
| Property patterns | `key is { Length: > 0 }`, `variants is { Count: > 0 }` | concise "non-null and non-empty" defaulting |
| `BinaryPrimitives` | `PackerGenerator` | explicit little-endian length field |
| `DeflateStream` / `ReadExactly` | `PackerGenerator` | compression + exact-length decompression |
| Compile-a-stub-that-embeds-a-compiled-payload | `SelfExtractingPackerGenerator`, `InertPackerGenerator` | two `csc` passes: payload → blob → stub, so the payload never sits in cleartext on disk |
| Shared pack transform + stub preamble | `Packing` | one container definition makes the positive and negative packers static twins; they differ only in the stub tail |
| Shared behaviour templates (`record Behavior(Func<Random,string>)`) | `SuspiciousBehaviors` | one definition drives the open hard-negatives, the hidden-and-run packer payload, and the hidden-but-inert packer payload |
| `Convert.ToHexStringLower` | data generators' `Token` | seeded high-entropy filler |
| `ProcessStartInfo.ArgumentList` | `CodeCompiler` | pass 160+ `/reference:` args without a shell or quoting |
| Template-method pattern | `CompiledSampleGenerator` + leaves | one place owns the loop; leaves own only their source |
| `Parallel.ForEachAsync` (bounded) | `CompiledSampleGenerator` | fan out the slow `csc` calls across cores while sources stay sequential/deterministic |
| `async`/`await` + `CancellationToken` throughout | all generators | concurrent compilation + cooperative cancellation of a long corpus run |

File-scoped namespaces, nullable reference types, target-typed `new`, and expression-bodied members are used throughout.

---

*Operational note: a real run writes EICAR into `data/generated/samples/positive/`, so exclude the `data/` directory from Defender first (see `docs/static.md`). The whole `data/generated/` tree is wiped and rebuilt on every run — never put anything you want to keep there. The manifest uses reflection-based JSON, which works under normal execution but would need a source-generated context if `SWAV.Host` is ever published trimmed/AOT.*
