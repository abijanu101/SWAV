# SWAV.Generator — a primer

`SWAV.Generator` builds the labelled evaluation corpus SWAV is scored against: benign samples (negatives), malicious samples (positives), and the decoy documents the file-touching positives operate on. It is a class library over `SWAV.Core` (for the `Sample` model), driven today by `SWAV.Host`'s entry point.

Every executable sample is a **standalone compiled program**. The build machine has no native toolchain, only the .NET SDK, so samples are **managed PEs** compiled from C# through the SDK's bundled Roslyn (`csc`) — no NuGet dependency, no native compiler. Static detectors read the PE bytes; dynamic detectors run the sample under `dotnet sample.exe` in the sandbox.

On disk a corpus looks like:

```
data/
├── samples/negative/   benign .exe
├── samples/positive/   malicious .exe / .bin
├── dummies/            decoy .docx / .xlsx
└── manifest.json       { path, malicious, generator } per sample
```

## 1. High-level design

Each artifact type and the class that produces it:

| Artifact | Category · label | Produced by | How it's made |
|---|---|---|---|
| Trivial harmless program (`benign_NN.exe`) | Negative · benign | `SimpleBenignGenerator` | compiled C# (arithmetic + print) |
| PowerShell launcher (`ps_spawn_NN.exe`) | Negative · benign | `PowerShellSpawnerGenerator` | compiled C#; spawns `powershell` with a harmless command |
| File-churn program (`churn_NN.exe`) | Negative · benign | `FileChurnGenerator` | compiled C#; create/modify/delete in a private temp dir |
| Loopback beacon (`beacon_NN.exe`) | Negative · benign | `LoopbackBeaconGenerator` | compiled C#; opens a `127.0.0.1` listener briefly |
| EICAR carrier (`eicar_NN.exe`) | Positive · malicious | `EicarCarrierGenerator` | compiled hello-world + an EICAR variant appended as overlay |
| Packed payload (`packed_NN.bin`) | Positive · malicious | `PackerGenerator` | `Deflate` + XOR container of its own payload |
| Ransomware (`.exe`) | Positive · malicious | `RansomwareGenerator` | **stub** — author & vet in a sandbox |
| Decoy document (`*.docx`) | decoy | `DocxGenerator` | hand-written OOXML package |
| Decoy spreadsheet (`*.xlsx`) | decoy | `XlsxGenerator` | hand-written OOXML package |

Everything is sequenced by **`GeneratorService`**, built on shared infrastructure: **`CodeCompiler`** (C# → PE), **`CompiledSampleGenerator`** (base for the compiled leaves), **`EicarVariants`** and **`MinimalOoxml`** (helpers).

The three hard negatives (`ps_spawn`, `churn`, `beacon`) are the **false-positive stress test**: they raise behavioural signals (spawn PowerShell, ransomware-like file access, a listening socket) while doing no harm, so a good engine flags the pattern without convicting.

## 2. Component by component

**`GeneratorService`** — the orchestrator. Creates the layout, generates decoys first, then runs each category: `negativeCount`/`positiveCount` are split as evenly as possible across that category's generators (`SplitEvenly`, remainder to the earliest), and each generator is asked for its share. Writes `manifest.json` and returns the corpus. Generation is **additive** (never deletes); defaults are 20/20 samples and 10 decoys per type.

**`ISampleGenerator`** — one technique per implementation: `Name`, `Category`, and `GenerateAsync(outputDirectory, count, ct)`. Generators are **standalone** — each builds from scratch, so order doesn't matter. **`IDummyFileGenerator`** is the decoy equivalent (`Extension`, `GenerateAsync(directory, count, ct)`). **`SampleCategory`** (`Negative`/`Positive`) fixes both output routing and the ground-truth label.

**`CodeCompiler`** — compiles a C# source string into a runnable PE by invoking the SDK's `csc.dll` as a child `dotnet` process. Paths (csc, the reference pack, the runtime version) are discovered from the running runtime, not hard-coded; it also emits the `.runtimeconfig.json` (with `rollForward: LatestMinor`) so the sample runs against whatever matching runtime the sandbox has. A non-zero exit throws with the compiler output.

**`CompiledSampleGenerator`** — abstract base implementing the count loop, file naming (`<stem>_NN.exe`) and compilation. A leaf supplies only `FileStem`, `IsMalicious`, and `BuildSource(Random)`; an optional `PostProcessAsync` hook runs after compilation. The `Random` is seeded, so each sample's source varies slightly (distinct bytes/hashes) yet runs repeat.

**Negative leaves** (`SimpleBenign`, `PowerShellSpawner`, `FileChurn`, `LoopbackBeacon`) — each is a `BuildSource` returning a small C# program from a template, with a few per-sample constants substituted (a token, a port, a round count). That's the whole leaf.

**`EicarVariants`** — the canonical EICAR test string plus its spec-permitted trailing-whitespace variants. Stored base64 so the literal never sits contiguously in our own assembly (which Defender would quarantine); decoded only at generation time. The detector holds **only** the canonical form, so carrying variants makes detection a **fuzzy** match rather than exact.

**`EicarCarrierGenerator`** — compiles a trivial hello-world, then (in `PostProcessAsync`) appends one EICAR variant as **overlay data** after the PE, rotating through the variants across samples. Appending post-compile keeps the real EICAR string out of the temporary `.cs`.

**`PackerGenerator`** — not compiled; it `Pack`s its own payload (an EICAR variant) into a self-describing container — `8-byte magic | 4-byte LE length | XOR(Deflate(payload), key)`. The bytes no longer match a signature or exact hash and entropy climbs: the **static-evasion test**. `Unpack` round-trips it (asserted by tests, and a reference for a future unpacker).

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
| `Convert.ToHexStringLower` | data generators' `Token` | seeded high-entropy filler |
| `ProcessStartInfo.ArgumentList` | `CodeCompiler` | pass 160+ `/reference:` args without a shell or quoting |
| Template-method pattern | `CompiledSampleGenerator` + leaves | one place owns the loop; leaves own only their source |
| `async`/`await` + `CancellationToken` throughout | all generators | cooperative cancellation of a long corpus run |

File-scoped namespaces, nullable reference types, target-typed `new`, and expression-bodied members are used throughout.

---

*Operational note: a real run writes EICAR into `samples/positive/`, so exclude the output `data/` directory from Defender first (see `docs/signatures.md`). The manifest uses reflection-based JSON, which works under normal execution but would need a source-generated context if `SWAV.Host` is ever published trimmed/AOT.*
