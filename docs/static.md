# SWAV static analysis — a primer

The static stage inspects a sample **without running it**. `StaticDetectorService` owns four on-host detectors and treats them as two tiers: the **definitive** detectors (signature, ssdeep, YARA) can conclusively block, while the **probabilistic** one (EMBER) only contributes a soft prior that the dynamic stage later refines. Everything lives in `SWAV.Core`.

```
StaticDetectorService ── IStaticDetector[] ──┬─ SignatureDetector   (SHA-256 vs hash DB)
                                             ├─ SsdeepDetector      (fuzzy hash vs ssdeep DB)
                                             ├─ YaraDetector        (libyara rules, via dnYara)
                                             └─ EmberDetector       (ML.NET LightGBM on EMBER features)
```

## 1. Orchestration & risk aggregation

A detector reports a `DetectorVerdict(Detector, Kind, Score)` of one of two kinds:

- **`Definitive`** (signature, ssdeep, YARA) — a hash/rule match *is* proof. `Score` is 1 (matched) or 0 (clear).
- **`Probabilistic`** (EMBER) — `Score` is `P(malicious)` in `[0,1]`. It is evidence, never a conviction. `0.5` is neutral (an abstaining detector).

`StaticDetectorService(IEnumerable<IStaticDetector> detectors, double basePrior = 0.5)` runs them in order and:

- **A definitive match short-circuits to `Verdict.Deny` immediately** (`Score = 1.0`), skipping the rest. A definitive miss contributes nothing.
- **Probabilistic scores accumulate as log-odds** (`RiskScore`): the running score starts at `logit(basePrior)`, each soft signal adds its log-likelihood ratio `logit(p) − logit(basePrior)`, and the stage reports `sigmoid(score)` as `ScanResult.Score`. **The static stage never denies on soft evidence** — that probability is the *prior the dynamic stage starts from*, and the early-exit threshold lives there.
- Absent a definitive match the static verdict is therefore always `Verdict.Allow` — meaning "not conclusively blocked; carried forward as a prior," **not** "cleared."

The definitive deny is a **set union** (denied iff any definitive detector matches), so their order never changes the verdict or the metrics — only runtime work and which detector is credited. They are ordered **cheapest/highest-hit first** — **Signature** (O(1) hash lookup) → **YARA** (bounded single-pass scan, the highest hit rate here) → **ssdeep** (comparison cost grows with the fuzzy DB, lowest hit rate) — so a cheap, likely match early-exits before the pricier detectors run. The probabilistic EMBER is last (it never short-circuits anyway). This soft-tier placement is the key design choice: a packer that evades the definitive tier no longer gets *convicted* by EMBER's entropy — it gets a *suspicion score* that only a behavioural observation can confirm or clear. See §4 for why that matters.

> **Why log-odds?** It makes EMBER's probability the literal starting point and every later (weaker) dynamic signal a tunable additive nudge, with one threshold applied at the end. A signal equal to the prior moves nothing; strong evidence moves a lot; nothing saturates at 0/1. See `RiskScore`.

## 2. Detectors

### SignatureDetector — `SignatureDetector(signatureDatabasePath)`
Computes the sample's **SHA-256** and checks membership in a database of known-malicious hashes. Exact by design, so it is brittle to any byte change (repack, appended byte) — which is exactly what the fuzzy and ML detectors cover. `SignatureDetector.ComputeHash(path)` builds DB entries. A missing database ⇒ nothing matches (benign).
- **DB:** `data/signatures/hashes.txt` — one lower-case SHA-256 hex per line; blank lines and `#` comments ignored. Populated from **real public threat intel**: 10,000 SHA-256 from the MalwareBazaar full export (mirrored on [GitHub](https://github.com/fudong-huang/hash-based-malware-family-clustering)). Downloaded, so git-ignored. Our synthetic corpus matches none of it by design — see `docs/results.md`.

### SsdeepDetector — `SsdeepDetector(fuzzyDatabasePath, similarityThreshold = 70)`
Computes the sample's **ssdeep** (context-triggered piecewise hash, via the managed **SSDEEP.NET** package) and compares it against a database of known-malicious fuzzy hashes, scoring 0–100; a score `>= similarityThreshold` is a hit. Catches *near*-duplicates (lightly mutated variants) that the exact signature misses. `SsdeepDetector.ComputeHash(path)` builds DB entries.
- **DB:** `data/signatures/fuzzy.txt` — one ssdeep hash per line; `#` comments ignored. Currently empty: a public SHA-256+ssdeep dump is only offered by MalwareBazaar, which since 21 Oct 2026 needs a free Auth-Key (`auth.abuse.ch`). With a key it can be filled from the same export; it does not change this corpus's results.

### YaraDetector — `YaraDetector(rulesPath)`
Real **libyara** pattern matching via the **dnYara** package (native engine from `dnYara.NativePack`). Compiles a `.yar` ruleset once at construction, then scans each sample's bytes; any matching rule ⇒ malicious. Missing ruleset ⇒ benign.
- The ruleset is read as text and added with `Compiler.AddRuleString` (not `AddRuleFile`, which holds the `.yar` open for the detector's lifetime and locks it).
- `YaraRuleset.WriteDefault(path)` writes a starter ruleset: an **EICAR** rule (string built from base64 so no raw EICAR sits in source) and a **`SWAV_Packed_Container`** rule matching the packer's `SWAVPK01` magic. Write it under `data/` (Defender-excluded), since the written file contains the real EICAR string.
- **Rules:** `data/signatures/rules.yar`.
- The detector is `IDisposable` (releases the libyara context/rules).

### EmberDetector — `EmberDetector(modelPath, deciderThreshold = null)`
PE-feature ML classifier, normally the one **probabilistic** detector. Loads a LightGBM model, extracts byte-level features, and (by default) reports the model's `probability` as a soft `DetectorVerdict.Probabilistic` — it does **not** threshold to a verdict and never convicts on its own. Passing `deciderThreshold` instead makes it a **definitive decider** that denies at `probability ≥ threshold`; this exists only to demonstrate the false-positive cost of that choice (the `+ EMBER (decider)` row of the staircase in `docs/results.md`). **If no model file exists it abstains** (neutral `0.5` as a scorer, or a clean miss as a decider) rather than throwing, so the pipeline runs before a model is trained.
- **Model:** `data/EMBER/model.zip`.

## 3. The EMBER pipeline

Full EMBER uses a 2381-feature vector that needs LIEF-based PE parsing (Python). To stay self-contained **and** keep train/inference features identical, SWAV uses the two **LIEF-free** EMBER feature groups:

- **Byte histogram** (256) — counts of each byte value, normalised by sum.
- **Byte-entropy histogram** (256) — EMBER's sliding-window (2048 / step 1024) coarse-entropy grid, normalised by sum.

`EmberFeatures` implements both, matching `ember.features`' definitions exactly:
- `Extract(byte[])` recomputes them from a PE's bytes at **inference**.
- `FromRawCounts(histogram, byteentropy)` reads them from EMBER's precomputed raw-feature JSONL at **training**.

Because both paths normalise the same raw counts identically, the 512-feature vectors are directly comparable — no LIEF, no Python at runtime. (Adding the header/section/import groups later would require a PE parser matching EMBER's vectorisation.)

**Training** (`EmberModel.Train`): ML.NET `LightGbm` binary classifier over the 512 features, with a train/test split, returning accuracy / AUC / F1. Saves `model.zip`. `EmberDataset.ReadJsonl` reads the dataset (skipping `label == -1` unlabelled rows).

### Getting the data (a subset, not the 1.6 GB archive)

EMBER2018 ships as a single `.tar.bz2`. bz2 is a sequential stream, so we decompress and **abort early** to pull only a subset:

```bash
curl -s https://ember.elastic.co/ember_dataset_2018_2.tar.bz2 \
  | tar -xjO ember2018/train_features_1.jsonl \
  | head -n 30000 > data/EMBER/subset.jsonl
```

`head` closing the pipe SIGPIPEs `curl`/`tar`, so only ~tens of MB are fetched. 30 000 rows → 21 966 labelled (≈11.6 k malicious, ≈10.4 k benign). Each JSON line carries `histogram[256]`, `byteentropy[256]` and `label`.

### Training result

```
dotnet run --project src/SWAV.Host -- train-ember data/EMBER/subset.jsonl data/EMBER/model.zip
```

On the 30 k-row subset (17 613 train / 4 353 test): **accuracy 0.918, AUC 0.974, F1 0.922** — strong for a 512-feature byte-level model.

## 4. Running the pipeline

Interim commands on `SWAV.Host` (until `ServiceFactory`/`SwavHost` wire this from XML):

| Command | Does |
|---|---|
| `dotnet run --project src/SWAV.Host` | generate the corpus into `data/generated/` |
| `… -- train-ember <jsonl> [model.zip]` | train the EMBER model, print metrics |
| `… -- scan` | build all four detectors (inputs from `data/`), scan `data/generated/manifest.json`, print the definitive confusion matrix + the deferred EMBER priors |
| `… -- staircase` | run the cumulative detector configs (signature → +ssdeep → +YARA → +EMBER decider → +EMBER scorer) and print the FPR/FNR matrix — see `docs/results.md` |

End-to-end `scan` over the generated corpus (40 samples, default `basePrior = 0.5`, no signature/fuzzy DB populated):

```
Static (definitive) verdict — Deny only on a signature/ssdeep/YARA match; soft EMBER prior deferred:
  TP=14 TN=20 FP=0 FN=6   accuracy = 0.850
  (FN here = evasive malware not conclusively blocked — carried forward as a prior, not cleared)
  definitive hits: YARA=14
EMBER prior handed to the dynamic stage (floor 0.50):
  malicious deferred: 6 elevated (mean prior 0.89)  of 6
  benign    deferred: 4 elevated (mean prior 0.91)  of 20
  (malicious & benign priors overlap ⇒ the static stage cannot separate them; dynamic must)
```

The positives split three ways (7 EICAR carriers + 7 `SWAVPK01` packed containers + 6 self-extracting packers); the 20 negatives include 4 **inert packers**.

- **Definitive: YARA = 14** — the 7 EICAR carriers (EICAR rule) and the 7 packed `.bin` containers (the `SWAVPK01` magic rule). Each is conclusively blocked the moment YARA runs. These are the only hard convictions.
- **FN = 6, FP = 0** — the 6 `sxpacked_*` self-extracting packers carry no EICAR string and no container magic, so the definitive tier misses them. They are **not convicted** (that is why FP stays 0 even though the 4 inert packers look identical) — they are *deferred* with a prior, not cleared.
- **The deferred priors are the whole point.** EMBER puts the 6 malicious packers at mean prior **0.89** and the 4 benign inert packers at mean prior **0.91** — the benign ones actually score *higher*. The distributions **completely overlap**, because on disk the two are twins (same `Packing` container; see `docs/generator.md`). Byte statistics see "packed", not "packed-and-executed".

**What this shows.** Making EMBER a soft prior rather than a hard verdict turns the earlier 4 false positives into an honest *"suspicious, can't tell"* signal:

1. **Packing beats signatures.** The self-extracting packer defeats all three definitive detectors — the static-evasion point. Nothing in the static stage can conclusively block it.
2. **Entropy can't read intent.** EMBER scores the malicious and benign packers identically, so no threshold on it could separate them without either missing malware or flagging benign packers. The right move is not to decide here at all — hand the prior down.

The malicious `sxpacked_*` drops a payload and spawns a child process; the benign `inertpack_*` inflates to memory and discards it. Identical on disk, opposite at runtime — so **only the dynamic stage, seeded by this prior, can separate them**. That hand-off is exactly what the log-odds score in §1 is built for. See `docs/generator.md` (`SelfExtractingPackerGenerator`, `InertPackerGenerator`, `Packing`).

## 5. File layout under `data/`

```
data/
├── signatures/
│   ├── hashes.txt     SignatureDetector  (downloaded public SHA-256 DB; git-ignored)
│   ├── fuzzy.txt      SsdeepDetector     (optional; git-ignored)
│   └── rules.yar      YaraDetector       (generated by YaraRuleset.WriteDefault; committed)
├── EMBER/                      git-ignored (large / locally trained)
│   ├── subset.jsonl   downloaded EMBER feature subset
│   └── model.zip      trained LightGBM model
└── generated/                 git-ignored — wiped & rebuilt each generator run
    ├── samples/{negative,positive}/
    ├── dummies/
    └── manifest.json          what `scan` reads
```

The detectors read their inputs from `data/signatures/` and `data/EMBER/`; the corpus being scored lives under `data/generated/` and is regenerated from scratch each run.

## 6. Dependencies & caveats

- **NuGet (on `SWAV.Core`):** `SSDEEP.NET` (managed ssdeep), `dnYara` + `dnYara.NativePack` (native libyara), `Microsoft.ML` + `Microsoft.ML.LightGbm`.
- **MSB3246 build warning** ("PE image does not have metadata") refers to the native `libyara.dll` from `dnYara.NativePack` — it is native, not managed; the warning is benign.
- **ML.NET needs a JIT host.** ML.NET uses `Reflection.Emit`, which is disabled in file-based apps (`dotnet run file.cs`) — they fail with "Dynamic code generation is not supported". Run EMBER code through the `SWAV.Host` exe or the test host, not a loose-script harness. A trimmed/AOT publish would also break it (and the reflection-based manifest JSON); both would need source-generated alternatives.
- **Defender.** The YARA ruleset and EICAR samples contain the real EICAR string, and the EMBER subset is large — keep everything under `data/` (git-ignored) and exclude that tree from Defender before a real run.

## 7. Tests

`tests/SWAV.Core.Tests` (27 tests):
- **StaticDetectorService** — definitive miss ⇒ allow, definitive match ⇒ deny-with-early-exit (later detectors not called), probabilistic never denies but sets the prior, log-odds accumulation, definitive match overrides a soft signal, definitive miss leaves the prior untouched.
- **SignatureDetector** — DB hit, unknown hash, missing DB, missing file.
- **SsdeepDetector** — near-duplicate detected, unrelated not, empty DB.
- **YaraDetector** — rule match / no-match, missing ruleset, default ruleset compiles and catches the packer magic.
- **EmberFeatures** — 512-length, per-group normalisation, determinism, raw-count path, empty file.
- **EmberModel / EmberDetector** — train→save→load→predict round-trip (AUC > 0.9), flags high-entropy, clears low-entropy, abstains with no model.
