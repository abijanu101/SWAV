# SWAV

A two-tier malware detector that escalates through cheap, certain checks before spending effort on expensive ones. Every sample is scored as one running risk in log-odds; a single threshold gives **Allow** or **Deny**.

## How it works

**Static tier** (in-process, synchronous) runs four detectors in order:

1. **Signature** — SHA-256 lookup. O(1), zero false positives, maximally brittle.
2. **ssdeep** — fuzzy hashing (SSDEEP.NET); a hit at similarity ≥ 70.
3. **YARA** — content rules (dnYara + native libyara).
4. **EMBER** — an ML.NET LightGBM model over 512 byte-histogram/entropy features. The first three are *definitive* (a match denies); EMBER never convicts alone — it feeds a soft prior.

**Dynamic tier** runs only on samples the static tier can't resolve. The sample runs inside **Windows Sandbox** while two detectors watch it:

- **Behavior** — a Sysmon event log scored by Hayabusa's Sigma rules.
- **Memory** — a full RAM image (WinPmem) scored by Volatility's `windows.malfind`.

The sample's EMBER posterior becomes the dynamic stage's prior; behaviour and memory fold on top in log-odds. The host owns the verdict — the in-VM runtime is a pure sensor that collects evidence and ships it back over a length-prefixed TCP channel.

## Requirements

- **Windows 11 Pro / Enterprise / Education** (the dynamic stage needs Windows Sandbox)
- **.NET 10 SDK**
- **Python 3** on PATH (for the Volatility venv)

## Setup

Three scripts, in order. The first two need no admin; the third does — **and the first run requires a reboot** (enabling Windows Sandbox).

```powershell
# 1. Build the solution + download data. Add -WithEmber to also fetch and train the ML model.
./setup-dependencies.ps1          # .NET SDK check, restore+build, public SHA-256 signature DB

# 2. Dynamic-stage tools into data/tools/ (all gitignored).
./setup-tools.ps1                 # Sysmon, Hayabusa, WinPmem, Volatility 3 (needs Python 3)

# 3. Machine configuration — RUN AS ADMINISTRATOR (it will offer to self-elevate).
./setup-configure.ps1
```

Step 3 does three things, all idempotent:

- **Defender exclusion** for `data/` — SWAV's positive corpus includes the EICAR test string, which real-time AV quarantines on write; without the exclusion the signature-row samples vanish before the scanner reads them.
- **Enables the Windows Sandbox feature** (`Containers-DisposableClientVM`) — **this needs a reboot the first time.**
- **Firewall rule** — an inbound TCP rule for the sandbox's heartbeat port; without it the host's `accept` is silently blocked (the sandbox NATs, so the guest dials the host's default gateway and the host listens on `0.0.0.0`).

After step 3, **reboot**, then run.

## Run

```powershell
# Full pipeline over the whole corpus (generates it if missing) + a confusion matrix.
dotnet run --project src/SWAV.Host -- scan

# Re-generate the corpus from scratch first.
dotnet run --project src/SWAV.Host -- scan --fresh

# Score a single file.
dotnet run --project src/SWAV.Host -- path\to\file.exe
```

Without the EMBER model the detector abstains (neutral 0.5 prior); without the sandbox tools the dynamic stage is skipped and `scan` falls back to static-only.

## Results

Evaluated as a staircase — start with exact signatures, add one detector per row, and watch each layer catch what the previous one structurally couldn't. Corpus: 40 samples, 20 malicious / 20 benign.

| Step | FPR | FNR | TP/TN/FP/FN | What this layer newly catches |
|---|---|---|---|---|
| Signature only | 0.000 | 0.950 | 1 / 20 / 0 / 19 | the 1 canonical EICAR |
| + ssdeep | 0.000 | 0.800 | 4 / 20 / 0 / 16 | carrier reference + 2 mild variants (+3) |
| + YARA | 0.000 | 0.250 | 15 / 20 / 0 / 5 | heavy carriers, whitespace variants, packed containers (+11) |
| + EMBER (decider) | 0.200 | 0.000 | 20 / 16 / 4 / 0 | the 5 evasive packers — but convicts 4 inert twins |
| + EMBER (scorer) | 0.000 | 0.250 | 15 / 20 / 0 / 5 | demote EMBER: FP→0, packers deferred |

**Full pipeline (static + dynamic), 40 samples: TP = 15, TN = 20, FP = 0, FN = 5** — accuracy 0.875, FPR 0.000, FNR 0.250. The dynamic stage changed no verdict: the complete pipeline lands on the same matrix as the EMBER-scorer row.

## Notes and limitations

- **Dynamic analysis is slow when you insist on being safe.** One scan of 16 sandbox-runnable samples took ~8 minutes, almost all of it the dynamic stage: a clean VM boot, a full ~10 GB RAM capture, and a Volatility pass over the whole image. The samples run in seconds — the safety (disposable VM, full memory image, no host exposure) is the expense.
- **The dynamic stage shows no measurable benefit here, and that's a ground-truth gap, not a design flaw.** The corpus's malice is static. The samples the dynamic stage exists to resolve — the self-extracting packers, statically inseparable from their inert twins — never run in the sandbox: they're compiled without a retained source, and a framework-dependent PE can't execute in the vanilla, no-.NET image. So the one case where dynamic analysis would pay off never reaches it, and those five packers stay false negatives.
- No behaviourally/memory-malicious *still-running* sample exists, so the dynamic detectors are only ever validated as "correctly staying quiet," never as a true positive.
- The corpus is auto-generated, not curated — the counts illustrate the escalation, not tuned performance.
