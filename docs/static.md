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

The definitive deny is a **set union** (denied iff any definitive detector matches), so their order never changes the final verdict or the scan metrics — only runtime work and which detector is credited. They run **Signature → ssdeep → YARA**: cheapest first (Signature is an O(1) hash lookup), then ssdeep **before** YARA on purpose. The ordering is metric-neutral for the scan, but the staircase measures each cumulative prefix, so putting fuzzy hashing ahead of YARA credits it with the near-duplicates it genuinely catches (the EICAR-carrier reference + mild variants) instead of YARA's broader substring match absorbing them first (see `docs/results.md`). The probabilistic EMBER is last (it never short-circuits anyway). This soft-tier placement is the key design choice: a packer that evades the definitive tier no longer gets *convicted* by EMBER's entropy — it gets a *suspicion score* that only a behavioural observation can confirm or clear. See §4 for why that matters.

> **Why log-odds?** It makes EMBER's probability the literal starting point and every later (weaker) dynamic signal a tunable additive nudge, with one threshold applied at the end. A signal equal to the prior moves nothing; strong evidence moves a lot; nothing saturates at 0/1. See `RiskScore`.

## 2. Detectors

### SignatureDetector — `SignatureDetector(signatureDatabasePath)`
Computes the sample's **SHA-256** and checks membership in a database of known-malicious hashes. Exact by design, so it is brittle to any byte change (repack, appended byte) — which is exactly what the fuzzy and ML detectors cover. `SignatureDetector.ComputeHash(path)` builds DB entries. A missing database ⇒ nothing matches (benign).
- **DB:** `data/signatures/hashes.txt` — one lower-case SHA-256 hex per line; blank lines and `#` comments ignored. Populated from **real public threat intel**: 10,000 SHA-256 from the MalwareBazaar full export (mirrored on [GitHub](https://github.com/fudong-huang/hash-based-malware-family-clustering)). Downloaded, so git-ignored. The `scan`/`staircase` commands also **seed the canonical EICAR SHA-256** (`275a021b…`) — the one hash our synthetic corpus shares with real AV DBs — so the exact detector catches canonical EICAR files but misses their whitespace variants. See `docs/results.md`.

### SsdeepDetector — `SsdeepDetector(fuzzyDatabasePath, similarityThreshold = 70)`
Computes the sample's **ssdeep** (context-triggered piecewise hash, via the managed **SSDEEP.NET** package) and compares it against a database of known-malicious fuzzy hashes, scoring 0–100; a score `>= similarityThreshold` is a hit. It catches *near*-duplicates (lightly mutated variants) that the exact signature misses — in the staircase, the EICAR-carrier reference + its mild variants. `SsdeepDetector.ComputeHash(path)` builds DB entries.
- **Measured limitation (important):** ssdeep is a *whole-file, size-gated* signal and **intentionally caps its score at the floor block size**, so it is unreliable on small inputs: the raw 68–72 B EICAR variants score only **18/100** despite near-identical hashes, below the 70 threshold, so ssdeep catches **none** of them. That is exactly why the corpus embeds EICAR in ~3 KB carriers (`EicarCarrierGenerator`) — above the floor, ssdeep works and catches the mild carriers, while the heavy ones diverge and fall to YARA. See *Appendix: ssdeep's small-input cap* in `docs/results.md`.
- **DB:** `data/signatures/fuzzy.txt` — one ssdeep hash per line; `#` comments ignored. Seeded with the **carrier reference** ssdeep (what fires) plus the canonical-EICAR ssdeep (which scores too low to fire). A broader public SHA-256+ssdeep dump is only offered by MalwareBazaar, which since 21 Oct 2026 needs a free Auth-Key (`auth.abuse.ch`); filling it from that export would not change this corpus's results (no synthetic sample resembles real malware).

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

`SWAV.Host` has two modes (plus one setup utility):

| Command | Does |
|---|---|
| `dotnet run --project src/SWAV.Host -- scan [--fresh]` | run the **full** pipeline (static → dynamic) over the whole corpus and print the confusion matrix; generates the corpus first if it's missing (or always, with `--fresh`) |
| `dotnet run --project src/SWAV.Host -- <file>` | run the full pipeline on a single file and print its verdict + per-detector breakdown |
| `… -- train-ember <jsonl> [model.zip]` | *(setup)* train the EMBER model and print metrics (the model is gitignored, so it has to be buildable) |

The static stage short-circuits on a definitive match (signature/YARA), so a convicted sample never reaches the sandbox; everything else carries its EMBER posterior forward as the dynamic stage's prior.

End-to-end `scan` over the generated corpus (40 samples, default `basePrior = 0.5`, `data/` excluded from Defender so the EICAR files survive):

```
Static (definitive) verdict — Deny only on a signature/ssdeep/YARA match; soft EMBER prior deferred:
  TP=15 TN=20 FP=0 FN=5   accuracy = 0.875
  FPR = 0.000   FNR = 0.250
  (FN here = evasive malware not conclusively blocked — carried forward as a prior, not cleared)
  definitive hits: Signature=1, YARA=11, ssdeep=3
EMBER prior handed to the dynamic stage (floor 0.50):
  malicious deferred: 5 elevated (mean prior 0.88)  of 5
  benign    deferred: 4 elevated (mean prior 0.91)  of 20
  (malicious & benign priors overlap ⇒ the static stage cannot separate them; dynamic must)
```

The positives include raw EICAR files, the **EICAR carriers** (EICAR embedded in a ~3 KB body — reference + mild + heavy variants), the `SWAVPK01` packed containers, and the self-extracting packers; the 20 negatives include 4 **inert packers**. *(Counts come from the auto-split corpus and are a work in progress — see the note in `docs/results.md`.)*

- **Definitive: Signature = 1, ssdeep = 3, YARA = 11** — the escalation in miniature. Signature catches only the one canonical EICAR whose hash is seeded. ssdeep, seeded with the ~3 KB **carrier reference**, then adds the reference + its 2 mild variants — near-duplicates the exact hash missed (**+3**). YARA finally matches the EICAR string everywhere it appears — the heavy carriers, the raw whitespace variants, and the `SWAVPK01` containers (**+11**). 15 hard convictions total. (See the staircase in `docs/results.md` for the full exact → fuzzy → content breakdown.)
- **FN = 5, FP = 0** — the self-extracting packers carry no EICAR string and no container magic, so the definitive tier misses them. They are **not convicted** (that is why FP stays 0 even though the 4 inert packers look identical) — they are *deferred* with a prior, not cleared.
- **The deferred priors are the whole point.** EMBER puts the 5 malicious packers at mean prior **0.88** and the 4 benign inert packers at mean prior **0.91** — the benign ones actually score *higher*. The distributions **completely overlap**, because on disk the two are twins (same `Packing` container; see `docs/generator.md`). Byte statistics see "packed", not "packed-and-executed".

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
- **Defender.** The EICAR samples (raw, carriers) are the **real, inert EICAR test string**, so real-time AV quarantines them on write — and then the signature row catches nothing because the files are gone. **Exclude `data/` from Defender before generating/scanning:** run `./setup-configure.ps1` once (it adds the exclusion as admin, idempotently), or do it by hand with `Add-MpPreference -ExclusionPath <repo>\data`. The `scan`/`staircase` commands tolerate missing samples — they warn `N sample(s) absent` and evaluate the survivors — but the EICAR rows are only real with the exclusion in place. The YARA ruleset also contains the EICAR string for the same reason. (First-time setup of a machine: `./setup-dependencies.ps1` then `./setup-configure.ps1` — see those scripts.)

## 7. Tests

`tests/SWAV.Core.Tests` (27 tests):
- **StaticDetectorService** — definitive miss ⇒ allow, definitive match ⇒ deny-with-early-exit (later detectors not called), probabilistic never denies but sets the prior, log-odds accumulation, definitive match overrides a soft signal, definitive miss leaves the prior untouched.
- **SignatureDetector** — DB hit, unknown hash, missing DB, missing file.
- **SsdeepDetector** — near-duplicate detected, unrelated not, empty DB.
- **YaraDetector** — rule match / no-match, missing ruleset, default ruleset compiles and catches the packer magic.
- **EmberFeatures** — 512-length, per-group normalisation, determinism, raw-count path, empty file.
- **EmberModel / EmberDetector** — train→save→load→predict round-trip (AUC > 0.9), flags high-entropy, clears low-entropy, abstains with no model.
