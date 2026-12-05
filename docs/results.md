# SWAV scan results

A **staircase** evaluation of the static stage: start with exact signatures alone, add one detection component per row, and watch each layer catch precisely what the previous one *structurally could not*. The arc is the whole point — **exact hash → fuzzy hash → content rule → ML** — closing with the EMBER **decider → scorer** demotion (the "add it, then demote it if it misbehaves" step). Reproduce the whole table with:

```
./setup-configure.ps1                              # once, as admin — excludes data/ from Defender so EICAR survives
dotnet run --project src/SWAV.Host -- scan          # full pipeline over the corpus (generates it if missing)
```

> The per-row breakdown below was produced by an earlier `staircase` development mode. The host now exposes a single
> `scan` that runs the **whole** pipeline (static → dynamic) and reports the final confusion matrix; the layered arc
> each row illustrates still holds inside that one pass.

**Technique columns** record each detector's *role* at that step:

- **decider** — definitive detector; a match conclusively denies and short-circuits the pipeline.
- **scorer** — probabilistic detector; feeds the soft log-odds prior, never convicts on its own.
- **absent** — not yet added at this step.

**Metrics** (on the conclusive deny/allow decision, 40 samples = 20 malicious / 20 benign):

- **FPR** = FP / (FP + TN) — benign wrongly denied.
- **FNR** = FN / (FN + TP) — malicious not denied (with EMBER as a `scorer` the deferred packers count here, since static does not convict them).

> ⚠️ **Work in progress — the corpus is not yet curated.** The sample counts below come from the auto-generated 40-sample corpus (an even split across generators), not a handpicked set. Read the table for the *escalation* — which layer first catches which family — not as final tuned metrics; the exact TP/FP/FN counts will shift once the best samples are selected.

**The signature DB is real public threat intel** (not corpus-derived): `data/signatures/hashes.txt` is 10,000 SHA-256 hashes from the MalwareBazaar full export (mirrored on [GitHub](https://github.com/fudong-huang/hash-based-malware-family-clustering)), **plus one seeded entry**: the canonical EICAR SHA-256 — the single signature our corpus legitimately shares with real AV databases (every scanner ships it). Our synthetic malware matches none of the 10k public hashes, so the lone catchable sample is the canonical EICAR — deliberately cherry-picked to give the early rows a real, explainable catch (see the generator note below).

## Staircase

| Step | Signature | ssdeep | YARA | EMBER | FPR | FNR | TP/TN/FP/FN | adds |
|------|-----------|--------|------|-------|-----|-----|-------------|------|
| Signature only    | decider | absent  | absent  | absent  | 0.000 | **0.950** | 1/20/0/19 | the 1 canonical EICAR |
| + ssdeep          | decider | decider | absent  | absent  | 0.000 | **0.800** | 4/20/0/16 | **+3** carrier ref + 2 mild variants |
| + YARA            | decider | decider | decider | absent  | 0.000 | 0.250 | 15/20/0/5 | **+11** heavy carriers, whitespace variants, packed containers |
| + EMBER (decider) | decider | decider | decider | decider | **0.200** | 0.000 | 20/16/4/0 | **+5** the evasive packers (but convicts 4 inert twins) |
| + EMBER (scorer)  | decider | decider | decider | scorer  | **0.000** | 0.250 | 15/20/0/5 | demote: FP→0, packers deferred |

> Components are added in **runtime pipeline order: Signature → ssdeep → YARA → EMBER.** The three definitive detectors deny by set-union, so the order leaves the *final* verdict untouched — but the staircase's intermediate rows are deliberately order-dependent, because each row measures the cumulative subset so far. ssdeep is placed **before** YARA on purpose: its row then credits fuzzy hashing with the near-duplicates it genuinely catches (the carrier reference + mild variants), before YARA's broader substring match would otherwise absorb them. Each layer's `adds` column is what the previous layer *structurally could not* reach.
>
> ✅ **Live run over all 40 samples** (`setup-configure.ps1` excludes `data/` from Defender first — see below). Without that exclusion the EICAR-bearing samples are the real, inert test string and real-time AV quarantines them on write, so those rows catch nothing and `scan`/`staircase` warn `N sample(s) absent` and evaluate only the survivors. With `data/` excluded, generation then `staircase` reproduce the table above.

## Reading the staircase

- **1 — Signature (exact SHA-256): catches the canonical, nothing else.** The 10k-hash public DB matches none of our novel malware, but it is seeded with the **one** hash our corpus legitimately shares with real AV databases: the canonical EICAR (`275a021b…`, every scanner ships it). So exact hashing catches the single canonical EICAR file and **misses everything with the same pattern but a different byte** — the whitespace variants, and every carrier that embeds EICAR inside a larger body. One byte changes the whole hash. That brittleness is the first lesson, and the reason the next layers exist.
- **2 — Fuzzy (ssdeep): slight variants still caught — but not all.** Fuzzy hashing is seeded with the ssdeep of the **carrier reference** (a ~3 KB file with EICAR embedded). It now catches that reference *and its two mild variants* — near-duplicates that differ by a handful of bytes, which the exact hash shattered on. That's **+3** the signature missed: the first real win for generalizing past exact bytes. But it is *limited* — the two **heavy** carriers (same EICAR, very different body) score near 0 and slip through, and the raw 68-byte EICAR variants are too small for ssdeep to score at all (it caps tiny inputs — see [the appendix](#appendix-ssdeeps-small-input-cap-measured)). Fuzzy catches *some* variants, not all.
- **3 — YARA (content rules): catches every variant, by substring.** YARA matches the EICAR *string wherever it appears*, independent of surrounding bytes or file size — so it sweeps up everything fuzzy missed: the heavy carriers, the whitespace variants, and the `SWAVPK01` packed containers (**+11**). This is the step that shows why security teams invest in a shared **rule language**: a content rule generalizes across an entire family on one expression, where exact and fuzzy hashing each see only part of it. The only malware left is the self-extracting packers — no plaintext string, no magic.
- **4 — EMBER (ML): sensitive to packers → motivates dynamic analysis.** As a hard decider thresholded at 0.5, EMBER catches all the evasive packers on byte-level entropy (**+5**, FNR → 0) — but also convicts the inert packers, their byte-identical *benign* twins, for an FPR of 0.200. Entropy sees "packed," not "packed-and-executed." Driving FNR to zero this way costs false positives on things static analysis genuinely cannot separate — which is exactly why the next row demotes it.
- **5 — EMBER (scorer): demoted to a soft prior.** Feeding EMBER's probability into the log-odds prior instead of thresholding it removes the false convictions (FPR → 0); the packers go back to *deferred*, carried forward with an elevated suspicion score rather than cleared. Static refuses to decide a case it cannot resolve, and hands it to the **dynamic** detectors (Behavior, Memory) — the next staircase, seeded by this prior.

**The through-line.** Each definitive layer catches what the previous one structurally couldn't: exact hashing matches only an identical file; fuzzy matching generalizes to near-duplicates *of sufficient size*; content rules generalize to a pattern anywhere, at any size; ML generalizes furthest, to never-before-seen structure — but only probabilistically, which is why it belongs in the soft tier and not the definitive one.

### How the corpus is shaped (and why)

The demonstration leans on three deliberately-built positive families, all acknowledged in their generators:

- **Raw EICAR** (`EicarGenerator`) — the canonical 68-byte string + spec-permitted whitespace variants. Only the canonical SHA-256 is seeded, so *signature* catches the canonical and nothing else. (Fuzzy can't help here — 68 bytes is below ssdeep's floor.)
- **EICAR carriers** (`EicarCarrierGenerator`) — EICAR embedded in a ~3 KB body, at graded distances from a seeded reference: *mild* variants (a few bytes off → fuzzy **catches**) and *heavy* variants (different body → fuzzy **misses**, YARA still catches the string). This family is what makes the fuzzy step real; the raw 68-byte files are too small for it.
- **Packers** (`PackerGenerator`, `SelfExtractingPackerGenerator`) + their benign **inert** twins — the EMBER story: statically inseparable, so they motivate dynamic analysis.

The exact counts come from the auto-split corpus and are a work in progress — the point is the *shape* of the escalation, not tuned metrics.

---

# Appendix

## Appendix: ssdeep's small-input cap (measured)

We expected fuzzy hashing to rescue the EICAR whitespace variants that the exact SHA-256 missed — a one-byte change defeats SHA-256, and "survives small mutations" is fuzzy hashing's whole pitch. It doesn't, and the failure is instructive. Hashing the canonical EICAR and each variant **in memory** (so Defender never sees the bytes) and comparing them:

| Input | Size | ssdeep hash | Similarity vs canonical |
|-------|------|-------------|-------------------------|
| canonical           | 68 B | `3:a+JraNvsgzsVqSwHq9:tJuOgzsko`    | — |
| `+ \r\n`             | 70 B | `3:a+JraNvsgzsVqSwHq0:tJuOgzskl`    | **18** |
| `+ \n`               | 69 B | `3:a+JraNvsgzsVqSwHqN:tJuOgzsky`    | **18** |
| `+ "    "`           | 72 B | `3:a+JraNvsgzsVqSwHq/Fn:tJuOgzskYF` | **18** |
| `+ \t \r\n`          | 72 B | `3:a+JraNvsgzsVqSwHqjn:tJuOgzskW`   | **18** |

The hashes are *visibly* near-identical — same block size `3`, same leading digest, differing only in the final char or two — yet the score is **18/100**, nowhere near our 70 hit threshold. This is not a bug or a tuning miss: ssdeep **intentionally caps the similarity score when the block size is at its floor**, so that tiny files cannot produce confident matches. Below a few kilobytes there simply aren't enough context-triggered pieces to trust, and ssdeep would rather report "not similar" than risk a false positive. EICAR, at 68 bytes, is far below that floor.

> **Evidence (reproducible).** This isn't a one-off reading — it's asserted by a committed test, `EicarGeneratorTests.Fuzzy_hashing_cannot_catch_eicar_variants`, which hashes the canonical EICAR and every variant in memory (never touching disk, so Defender stays out of it) and checks each variant scores below the 70 threshold. Run it with:
> ```
> dotnet test tests/SWAV.Generator.Tests --filter "FullyQualifiedName~Fuzzy_hashing_cannot_catch_eicar_variants"
> ```
> The companion test `Canonical_variant_is_the_real_eicar_signature` backs the SHA-256 half (the canonical bytes hash to the published EICAR value), so both "the seeded signature really is EICAR's" and "fuzzy can't catch the tiny raw variants" are machine-checked.

### Proving it's the size, not the content

If the 18 is really a size artifact, then holding the *difference* constant and growing only the *length* should lift the score. It does. Take one fixed near-duplicate relationship — a single byte flipped near the start of a buffer — and compare only the first *k* bytes of each side:

| Bytes compared (k) | 64 | 128 | 256 | 512 | 1024 | 4096 |
|--------------------|----|-----|-----|-----|------|------|
| Similarity         | 26 | 44  | **86** | 94 | 99  | 99   |

The difference is identical at every row; only the length changes. The score climbs from capped-low (26, below threshold) to unmistakable (99) as the file crosses a few hundred bytes — so the **block-size floor, not the content, is what suppressed the solo EICAR score.** *(Asserted by `EicarGeneratorTests.Ssdeep_cap_is_a_size_effect_not_a_content_limit`.)*

Kept on-theme with EICAR: a **chain** of the whitespace variants (64 blocks, ~4.5 KB) versus the same chain with two blocks mutated scores **97** — a clear near-duplicate, where the 68-byte solo pair scored 18. *(Asserted by `Large_eicar_chain_is_matched_as_a_near_duplicate`.)* Note a *canonical* chain — one block repeated — is **not** usable as the reference: perfectly periodic content gives ssdeep a degenerate, all-`F` digest, and two differently-periodic files then score 0. Cycling the five variants keeps the content non-degenerate.

**Order-sensitivity.** Reordering is the one mutation fuzzy hashing only *partly* survives. With the DB holding `A‖B‖C` and the file `B‖A‖C` (same blocks, two swapped):

| Block size | Reordered `B‖A‖C` | Identical | Unrelated |
|------------|-------------------|-----------|-----------|
| 256 B      | **72**            | 100       | 0         |
| 1024 B     | **68**            | 100       | 0         |
| 4096 B     | **66**            | 100       | 0         |

The reordered file lands *right on the 70 boundary* — recognizably similar (far above an unrelated 0) but no longer a confident match. Fuzzy hashing degrades gracefully where an exact hash would collapse to zero, yet it is **not** order-invariant: shuffle enough and a genuine near-duplicate slips under the threshold. *(Asserted by `Ssdeep_partially_survives_block_reordering`.)*

**The lesson — and why the corpus has carriers.** Fuzzy hashing is a *whole-file, size-gated* technique: it answers "is this entire file broadly similar to a known-bad file?" and refuses to answer when the file is too small to make the question meaningful. That is exactly why the raw 68-byte EICAR variants score 18 and the `EicarCarrierGenerator` exists: embedding EICAR in a ~3 KB body lifts the sample above ssdeep's floor, and then fuzzy hashing does its job — it catches the carrier reference and its mild variants (the `+ ssdeep` staircase step) while still missing the heavy ones. **Give ssdeep enough bytes and it works; starve it and it caps out.** The cap is not a bug to route around — it is the technique honestly declining to guess on inputs too small to trust, which is precisely the behavior the size sweep above proves.

### Why this makes the case for YARA

The cap above is the sharpest argument in the project for a **rule format** like YARA. Contrast the two questions each technique can ask:

- **ssdeep** asks a *global, size-gated* question: "how similar is the whole file to this whole known-bad file?" It is blind to small or localized signals — a short malicious string, a specific byte sequence, a suspicious import — and goes silent entirely on small files.
- **YARA** asks a *local, size-independent* question: "does this specific pattern appear **anywhere** in the file?" It pins exactly the small local anomalies fuzzy hashing cannot see, at any file size. In the staircase it caught *every* EICAR-bearing file — canonical, whitespace variants, and the heavy carriers fuzzy missed — on a single content rule, with no size floor and no near-duplicate math.

So a good common rule format **widens coverage past what fuzzy hashing reaches**: anything you can characterize as a local anomaly, you can write a YARA rule for, and that rule is exact, size-independent, human-readable and shareable. In the staircase this is visible directly — fuzzy catches the mild carriers (whole-file similar to the reference) but misses the heavy ones; YARA catches *both*, plus the tiny whitespace variants, on the single EICAR string. Fuzzy hashing still earns its keep where YARA is weak — large, opaque, repacked binaries where no single local pattern survives but the overall structure does (exactly the carrier-reference-plus-mild-variants case) — but on string-bearing samples a content rule generalizes further.

## Appendix: pros and cons of each technique

Grounded in what the staircase actually showed on this corpus (role in parentheses):

### Signature — exact SHA-256 (definitive)
- **Pros:** zero false positives (a hash match *is* the file); O(1) lookup, trivially cheap; no tuning, no authoring; databases are public and shareable; a match is legally/operationally defensible proof.
- **Cons:** maximally brittle — one appended byte changes the whole hash, so it misses every EICAR variant and carrier (same pattern, different bytes), catching only the one canonical file whose exact hash it holds; useless against novel, polymorphic or repacked malware. **Highest FNR of any layer, alone.**

### YARA — content rules (definitive)
- **Pros:** matches *content patterns*, not exact bytes, so it survives byte-level mutation (caught canonical + all variants on one rule); finds **local** anomalies anywhere in the file regardless of size — no small-input floor; rules are human-readable, version-controllable and shareable in a common format; precise, so false positives are controllable.
- **Cons:** rules must be authored and maintained — it only catches what an analyst thought to describe; evaded by anything that removes the described pattern (the self-extracting packers carry no plaintext string and no magic → missed); broad rules risk false positives; rule sets sprawl over time.

### ssdeep — fuzzy / CTPH hashing (definitive)
- **Pros:** catches *near-duplicates* — lightly mutated or repacked variants of a known-bad binary — without any exact match or hand-written rule (in the staircase it caught the carrier reference + its mild variants, **+3** over exact signatures); excellent for clustering malware families by structural similarity; no rule authoring.
- **Cons:** **intentionally unreliable on small inputs** — caps the score at floor block size, so the 68-byte EICAR variants scored 18/100 despite near-identical hashes (which is why we embed EICAR in ~3 KB carriers to exercise it at all); a whole-file, size-gated signal blind to small local patterns; a *reordering* of the same blocks lands right at the threshold (partly survives, see above); structural similarity means an adversarial *benign* twin sharing the same structure draws a false positive — the same trap as EMBER; needs a threshold chosen per deployment.

### EMBER — gradient-boosted ML on byte features (scorer)
- **Pros:** generalizes to *unseen* malware — caught every evasive self-extracting packer that defeated the definitive detectors; needs no signature or rule; emits a calibrated *probability*, which makes it a natural soft prior rather than an all-or-nothing verdict.
- **Cons:** probabilistic, so as a hard decider it convicts benign look-alikes — thresholded at 0.5 it false-positived all 4 inert packers (**FPR 0.200**); cannot separate adversarial twins (malicious prior 0.88 vs benign 0.91 — the benign twins actually score *higher*); opaque; depends on a trained model that drifts as malware evolves. This is why SWAV demotes it to a **scorer** feeding the log-odds prior, never a decider.

### The staircase in one line
Exact signatures are certain but brittle (catch the one canonical EICAR); fuzzy hashing generalizes to near-duplicates of sufficient size (catches the carrier reference + mild variants, misses the heavy ones and anything too small); YARA generalizes to a content pattern anywhere at any size (catches every EICAR-bearing file); ML generalizes furthest, to unseen structure, but only probabilistically (catches the packers, so belongs in the soft tier). No single technique is sufficient, and each one's *weakness* is the next one's reason to exist — which is the whole point of the staircase.

---

*Footnote — the public fuzzy DB:* `data/signatures/fuzzy.txt` is seeded locally with the carrier reference's ssdeep (what fires in the staircase) plus the canonical-EICAR ssdeep (which scores too low to fire). A broader public SHA-256 **and** ssdeep dump is only offered by MalwareBazaar, which since 21 Oct 2026 requires a free Auth-Key (`auth.abuse.ch`); filling the DB from that export would not change this corpus's results, since no synthetic sample resembles real in-the-wild malware.
