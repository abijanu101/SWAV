# SWAV scan results

A **staircase** evaluation of the static stage: start with signatures alone, add one detection component per row, and watch FPR/FNR move. The last two rows show the EMBER **decider → scorer** demotion — the "add it, then demote it if it misbehaves" step. Reproduce the whole table with:

```
dotnet run --project src/SWAV.Host                 # (re)generate the 40-sample corpus
dotnet run --project src/SWAV.Host -- staircase     # prints the matrix below
```

**Technique columns** record each detector's *role* at that step:

- **decider** — definitive detector; a match conclusively denies and short-circuits the pipeline.
- **scorer** — probabilistic detector; feeds the soft log-odds prior, never convicts on its own.
- **absent** — not yet added at this step.

**Metrics** (on the conclusive deny/allow decision, 40 samples = 20 malicious / 20 benign):

- **FPR** = FP / (FP + TN) — benign wrongly denied.
- **FNR** = FN / (FN + TP) — malicious not denied (with EMBER as a `scorer` the deferred packers count here, since static does not convict them).

**Signature DBs are real public threat intel** (not corpus-derived): `data/signatures/hashes.txt` is 10,000 SHA-256 hashes from the MalwareBazaar full export (mirrored on [GitHub](https://github.com/fudong-huang/hash-based-malware-family-clustering)). The ssdeep DB is empty — MalwareBazaar's fuzzy export now requires a free Auth-Key (see footnote). Our corpus is freshly-compiled synthetic malware + EICAR, so **it matches no public hash** — which is exactly why the signature rows are the weak baseline.

## Staircase — 2026-12-03

| Step | Signature | YARA | ssdeep | EMBER | FPR | FNR | TP/TN/FP/FN |
|------|-----------|------|--------|-------|-----|-----|-------------|
| Signature only    | decider | absent  | absent  | absent  | 0.000 | 1.000 | 0/20/0/20 |
| + YARA            | decider | decider | absent  | absent  | 0.000 | 0.300 | 14/20/0/6 |
| + ssdeep          | decider | decider | decider | absent  | 0.000 | 0.300 | 14/20/0/6 |
| + EMBER (decider) | decider | decider | decider | decider | **0.200** | 0.000 | 20/16/4/0 |
| + EMBER (scorer)  | decider | decider | decider | scorer  | **0.000** | 0.300 | 14/20/0/6 |

> Components are added cheapest/highest-hit first (**Signature → YARA → ssdeep**), matching the runtime pipeline order. The three definitive detectors deny by set-union, so this order changes **no** metric — it only decides which detector is credited and minimises early-exit work.

## Reading the staircase

- **Signature only — FNR 1.000.** The 10k-hash public DB catches *nothing*. Our malware is synthetic and novel, so no SHA-256 matches — the textbook limit of exact-hash signatures: they only catch what's already known.
- **+ YARA — FNR 0.300.** The first real detection: the hand-written rules match the 14 EICAR carriers + `SWAVPK01` packed containers. The 6 self-extracting packers still evade (no string, no magic).
- **+ ssdeep — no change.** Fuzzy hashing catches *near-duplicates* of known malware; its DB is empty here, and even populated it would add nothing on this corpus — the samples it could catch (the EICAR variants) are already caught by YARA, and nothing else resembles real-world malware. On this corpus ssdeep is redundant given the YARA rules. *(Note: running ssdeep before YARA would instead attribute the EICAR-variant catches to ssdeep — same final metrics, different credit. See the ordering note above.)*
- **+ EMBER (decider) — FNR 0.000 but FPR 0.200.** Thresholding EMBER at 0.5 as a hard decider catches all 6 evasive packers — but also convicts the 4 inert packers, their byte-identical benign twins. Driving FNR to zero costs a 0.200 false-positive rate. **This is the row that motivates the demotion.**
- **+ EMBER (scorer) — FPR 0.000, FNR 0.300.** Demoting EMBER to a soft prior removes the false convictions; the 6 packers go back to *deferred* (counted as FN here, but carried forward with an elevated prior, not cleared). Static refuses to decide a case it cannot separate.

**The through-line.** Each definitive layer only ever *lowers* FNR (it can add a conviction, never remove one) and risks *raising* FPR. Signatures are safe but weak on novel malware; YARA adds targeted coverage; EMBER is the first component that, as a hard decider, trades FPR for FNR — which is why it belongs in the soft tier. The 0.300 FNR left at the bottom is the deferred packers: identical on disk to a benign twin, unresolvable by static analysis, and the reason the next steps of this staircase are the **dynamic** detectors (Behavior, Memory), seeded by EMBER's prior.

---

*Footnote — fuzzy DB:* a public SHA-256 **and** ssdeep dump is only offered by MalwareBazaar, which since 21 Oct 2026 requires a free Auth-Key (`auth.abuse.ch`). With a key, `data/signatures/fuzzy.txt` can be filled from the same export; it does not change this corpus's results (no synthetic sample resembles real malware), but makes the ssdeep row real rather than empty.
