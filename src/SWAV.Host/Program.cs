// TODO: build services from config via ServiceFactory and run SwavHost.
// Interim entry: corpus generation (default), EMBER training (train-ember), or a static scan of the corpus (scan).
using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Serialization;
using SWAV.Core.Detectors;
using SWAV.Core.Detectors.Dynamic;
using SWAV.Core.Detectors.Static;
using SWAV.Core.Detectors.Static.Ember;
using SWAV.Core.Models;
using SWAV.Core.Network;
using SWAV.Core.Services;
using SWAV.Core.Services.Sandbox;
using SWAV.Generator;
using SWAV.Generator.Compilation;
using SWAV.Generator.Generators.Data;
using SWAV.Generator.Generators.Negative;
using SWAV.Generator.Generators.Positive;

if (args is ["train-ember", var jsonlPath, .. var rest])
{
    var modelOut = rest.Length > 0 ? rest[0] : Path.Combine("data", "EMBER", "model.zip");
    Console.WriteLine($"Reading EMBER features from {jsonlPath} ...");
    var rows = EmberDataset.ReadJsonl(jsonlPath).ToList();
    Console.WriteLine($"Training LightGBM on {rows.Count} labelled rows ...");

    var metrics = EmberModel.Train(rows, modelOut);
    Console.WriteLine($"Saved model -> {Path.GetFullPath(modelOut)}");
    Console.WriteLine($"  train/test rows : {metrics.TrainRows}/{metrics.TestRows}");
    Console.WriteLine($"  accuracy        : {metrics.Accuracy:F4}");
    Console.WriteLine($"  AUC             : {metrics.AreaUnderRocCurve:F4}");
    Console.WriteLine($"  F1              : {metrics.F1Score:F4}");
    return 0;
}

if (args is ["scan", ..])
{
    var dataRoot = Path.GetFullPath("data");           // committed inputs: ruleset, hash DBs, EMBER model
    var corpusRoot = Path.Combine(dataRoot, "generated"); // the generated corpus + its manifest
    var rulesPath = Path.Combine(dataRoot, "signatures", "rules.yar");
    YaraRuleset.WriteDefault(rulesPath);
    SeedEicarSignature(Path.Combine(dataRoot, "signatures", "hashes.txt"), Path.Combine(dataRoot, "signatures", "fuzzy.txt"));

    // Definitive detectors run Signature → ssdeep → YARA. The deny is a set-union, so order is metric-neutral: it
    // only decides which detector is *credited* and where the early exit fires. ssdeep runs before YARA on purpose
    // — it gives fuzzy hashing first crack at near-duplicates, so its real contribution is visible (nothing here,
    // because of ssdeep's small-input cap — see docs/results.md) instead of being hidden behind YARA's broader
    // content rules. EMBER (the probabilistic scorer) runs last — it never early-exits.
    var detectors = new IStaticDetector[]
    {
        new SignatureDetector(Path.Combine(dataRoot, "signatures", "hashes.txt")),
        new SsdeepDetector(Path.Combine(dataRoot, "signatures", "fuzzy.txt")),
        new YaraDetector(rulesPath),
        new EmberDetector(Path.Combine(dataRoot, "EMBER", "model.zip")),
    };
    var staticDetector = new StaticDetectorService(detectors);

    var manifest = JsonSerializer.Deserialize<List<ManifestEntry>>(
        await File.ReadAllTextAsync(Path.Combine(corpusRoot, "manifest.json")))!;

    // Skip any sample missing on disk — real-time AV quarantines the raw EICAR files unless data/ is excluded.
    var present = manifest
        .Where(e => File.Exists(Path.Combine(corpusRoot, e.Path.Replace('/', Path.DirectorySeparatorChar))))
        .ToList();
    if (present.Count < manifest.Count)
        Console.WriteLine($"WARNING: {manifest.Count - present.Count} sample(s) absent from disk — likely AV-quarantined. Exclude data/ from Defender so the EICAR samples are scanned.\n");

    // Hard (definitive) verdict is the only conclusive static decision; the soft EMBER prior rides along on Score
    // and is the seed for the dynamic stage, so we report it separately rather than folding it into the matrix.
    const double priorFloor = 0.5;   // "elevated" = the soft signal leans malicious
    int tp = 0, tn = 0, fp = 0, fn = 0;
    var definitiveHits = new Dictionary<string, int>();
    var deferredMal = new List<double>();
    var deferredBen = new List<double>();

    foreach (var entry in present)
    {
        var path = Path.Combine(corpusRoot, entry.Path.Replace('/', Path.DirectorySeparatorChar));
        var result = staticDetector.Scan(new Sample(path, entry.Malicious));

        var denied = result.Verdict == Verdict.Deny;
        if (denied)
        {
            foreach (var dv in result.DetectorVerdicts.Where(d => d.Kind == DetectorKind.Definitive && d.IsMalicious))
                definitiveHits[dv.Detector] = definitiveHits.GetValueOrDefault(dv.Detector) + 1;

            if (entry.Malicious) tp++; else fp++;
        }
        else
        {
            if (entry.Malicious) fn++; else tn++;             // not conclusively blocked by the static stage
            (entry.Malicious ? deferredMal : deferredBen).Add(result.Score);
        }
    }

    static string Elevated(List<double> priors, double floor)
    {
        var hi = priors.Where(p => p >= floor).ToList();
        var mean = hi.Count > 0 ? hi.Average() : 0.0;
        return $"{hi.Count} elevated (mean prior {mean:F2})";
    }

    var fpr = fp + tn > 0 ? fp / (double)(fp + tn) : 0.0;   // benign wrongly denied
    var fnr = fn + tp > 0 ? fn / (double)(fn + tp) : 0.0;   // malicious not denied

    Console.WriteLine($"Scanned {present.Count} samples.");
    Console.WriteLine("Static (definitive) verdict — Deny only on a signature/ssdeep/YARA match; soft EMBER prior deferred:");
    Console.WriteLine($"  TP={tp} TN={tn} FP={fp} FN={fn}   accuracy = {(tp + tn) / (double)present.Count:F3}");
    Console.WriteLine($"  FPR = {fpr:F3}   FNR = {fnr:F3}");
    Console.WriteLine("  (FN here = evasive malware not conclusively blocked — carried forward as a prior, not cleared)");
    Console.WriteLine("  definitive hits: " + string.Join(", ", definitiveHits.Select(kv => $"{kv.Key}={kv.Value}")));
    Console.WriteLine($"EMBER prior handed to the dynamic stage (floor {priorFloor:F2}):");
    Console.WriteLine($"  malicious deferred: {Elevated(deferredMal, priorFloor)}  of {deferredMal.Count}");
    Console.WriteLine($"  benign    deferred: {Elevated(deferredBen, priorFloor)}  of {deferredBen.Count}");
    Console.WriteLine("  (malicious & benign priors overlap ⇒ the static stage cannot separate them; dynamic must)");
    return 0;
}

if (args is ["staircase", ..])
{
    var dataRoot = Path.GetFullPath("data");
    var corpusRoot = Path.Combine(dataRoot, "generated");
    var rulesPath = Path.Combine(dataRoot, "signatures", "rules.yar");
    YaraRuleset.WriteDefault(rulesPath);
    SeedEicarSignature(Path.Combine(dataRoot, "signatures", "hashes.txt"), Path.Combine(dataRoot, "signatures", "fuzzy.txt"));

    var manifest = JsonSerializer.Deserialize<List<ManifestEntry>>(
        await File.ReadAllTextAsync(Path.Combine(corpusRoot, "manifest.json")))!;

    // Skip any sample missing on disk — real-time AV quarantines the raw EICAR files unless data/ is excluded.
    var present = manifest
        .Where(e => File.Exists(Path.Combine(corpusRoot, e.Path.Replace('/', Path.DirectorySeparatorChar))))
        .ToList();
    if (present.Count < manifest.Count)
        Console.WriteLine($"WARNING: {manifest.Count - present.Count} sample(s) absent from disk — likely AV-quarantined. Exclude data/ from Defender so the EICAR rows are real. Evaluating the {present.Count} present.\n");

    var signature = new SignatureDetector(Path.Combine(dataRoot, "signatures", "hashes.txt"));
    var ssdeep = new SsdeepDetector(Path.Combine(dataRoot, "signatures", "fuzzy.txt"));
    using var yara = new YaraDetector(rulesPath);
    var emberModel = Path.Combine(dataRoot, "EMBER", "model.zip");
    var emberDecider = new EmberDetector(emberModel, deciderThreshold: 0.5);   // EMBER as a hard decider
    var emberScorer = new EmberDetector(emberModel);                           // EMBER as a soft prior

    // Each step adds one component to the previous pipeline; the last two show the EMBER decider→scorer demotion.
    // Order is Signature → ssdeep → YARA, matching the runtime pipeline. ssdeep is added before YARA deliberately:
    // its row then shows what fuzzy hashing catches on its own (nothing — the small-input cap), instead of YARA
    // silently absorbing the credit one step earlier.
    (string Label, string Sig, string Ssd, string Yara, string Ember, IStaticDetector[] Detectors)[] steps =
    [
        ("Signature only",    "decider", "absent",  "absent",  "absent",  [signature]),
        ("+ ssdeep",          "decider", "decider", "absent",  "absent",  [signature, ssdeep]),
        ("+ YARA",            "decider", "decider", "decider", "absent",  [signature, ssdeep, yara]),
        ("+ EMBER (decider)", "decider", "decider", "decider", "decider", [signature, ssdeep, yara, emberDecider]),
        ("+ EMBER (scorer)",  "decider", "decider", "decider", "scorer",  [signature, ssdeep, yara, emberScorer]),
    ];

    (int Tp, int Tn, int Fp, int Fn) Evaluate(IStaticDetector[] detectors)
    {
        var svc = new StaticDetectorService(detectors);
        int tp = 0, tn = 0, fp = 0, fn = 0;
        foreach (var entry in present)
        {
            var path = Path.Combine(corpusRoot, entry.Path.Replace('/', Path.DirectorySeparatorChar));
            var denied = svc.Scan(new Sample(path, entry.Malicious)).Verdict == Verdict.Deny;
            if (entry.Malicious) { if (denied) tp++; else fn++; }
            else { if (denied) fp++; else tn++; }
        }
        return (tp, tn, fp, fn);
    }

    Console.WriteLine($"Staircase over {present.Count} samples (public SHA-256 DB: {CountDbEntries(Path.Combine(dataRoot, "signatures", "hashes.txt"))} hashes; fuzzy DB: {CountDbEntries(Path.Combine(dataRoot, "signatures", "fuzzy.txt"))} entries):\n");
    Console.WriteLine("| Step | Signature | ssdeep | YARA | EMBER | FPR | FNR | TP/TN/FP/FN |");
    Console.WriteLine("|------|-----------|--------|------|-------|-----|-----|-------------|");
    foreach (var step in steps)
    {
        var (tp, tn, fp, fn) = Evaluate(step.Detectors);
        var fpr = fp + tn > 0 ? fp / (double)(fp + tn) : 0.0;
        var fnr = fn + tp > 0 ? fn / (double)(fn + tp) : 0.0;
        Console.WriteLine($"| {step.Label} | {step.Sig} | {step.Ssd} | {step.Yara} | {step.Ember} | {fpr:F3} | {fnr:F3} | {tp}/{tn}/{fp}/{fn} |");
    }
    return 0;

    static int CountDbEntries(string path)
        => File.Exists(path) ? File.ReadLines(path).Count(l => l.Trim() is { Length: > 0 } t && !t.StartsWith('#')) : 0;
}

// Stub dynamic stage: launch the sandbox, stand up the host listener, and read the runtime's Ready/Heartbeat*3/Done
// stream — proving the host↔sandbox channel end-to-end before real detectors exist. Needs SWAV.Runtime published
// self-contained (the vanilla sandbox has no .NET) and the inbound port open in the firewall — see docs/wsb.md.
if (args is ["dynamic", .. var dynArgs])
{
    var runtimeDir = Path.GetFullPath(Path.Combine("artifacts", "runtime"));
    var toolsDir = Path.GetFullPath(Path.Combine("data", "tools"));   // optional; SandboxInitService skips it if absent

    var runtimeExe = Path.Combine(runtimeDir, SandboxPaths.RuntimeExe);
    if (!File.Exists(runtimeExe))
    {
        Console.WriteLine($"SWAV.Runtime is not published at {runtimeExe}. Publish it self-contained first:");
        Console.WriteLine($"  dotnet publish src/SWAV.Runtime -c Release -r win-x64 --self-contained -o \"{runtimeDir}\"");
        return 1;
    }

    // Opt-in batching: `dynamic --batch` runs many samples in ONE sandbox boot (amortising the ~minute of boot +
    // Sysmon install). Without it, a single sample runs the same code path (a batch of one). Explicit paths may follow
    // either form; with --batch and no paths, the whole publishable corpus is run.
    var batch = dynArgs is ["--batch", ..];
    var paths = batch ? dynArgs[1..] : dynArgs;

    // Resolve the selections to run: (source path on host, ground-truth label if known).
    List<(string Path, bool? Malicious)> selections;
    if (paths.Length > 0)
    {
        selections = [];
        foreach (var a in paths)
        {
            var p = Path.GetFullPath(a);
            if (!File.Exists(p)) { Console.WriteLine($"Sample not found: {p}"); return 1; }
            selections.Add((p, LookupCorpusLabel(p)));
        }
    }
    else if (batch)
    {
        selections = GatherPublishableCorpus();
        if (selections.Count == 0)
        {
            Console.WriteLine("No publishable corpus samples found (need managed samples with retained .cs). Generate the corpus first:");
            Console.WriteLine("  dotnet run --project src/SWAV.Host");
            return 1;
        }
        Console.WriteLine($"Batch over {selections.Count} corpus sample(s) — each published self-contained (a few seconds + ~70MB temp apiece).");
    }
    else
    {
        var benign = PickBenignCorpusSample();
        if (benign is null)
        {
            Console.WriteLine("No sample given and no benign corpus sample found. Generate the corpus first:");
            Console.WriteLine("  dotnet run --project src/SWAV.Host");
            return 1;
        }
        Console.WriteLine($"No sample given — using a benign corpus sample: {benign}");
        selections = [(benign, false)];
    }

    // The vanilla sandbox has no .NET, so a managed sample (its source retained as <stem>.cs) is republished
    // self-contained — named after its stem so each sample's exe and scoped log stay distinct. A real native PE (no
    // sibling source) is used as-is. One full publish per managed sample; outputs are thrown away after the run.
    Console.WriteLine("Preparing samples...");
    var samples = new List<Sample>();
    foreach (var (path, malicious) in selections)
    {
        var sourcePath = Path.ChangeExtension(path, ".cs");
        var runnable = File.Exists(sourcePath) ? PublishSampleSelfContained(sourcePath) : path;
        samples.Add(new Sample(runnable, malicious));
        Console.WriteLine($"  {Path.GetFileNameWithoutExtension(path)} -> {Path.GetFileName(runnable)}");
    }

    // Behavior analysis runs on the host (not the VM): Hayabusa over the scoped Sysmon log the guest ships back.
    var hayabusaDir = Path.Combine(toolsDir, "hayabusa");
    var behaviorAnalyzer = new BehaviorAnalyzer(hayabusaDir, Console.WriteLine);
    if (!behaviorAnalyzer.IsAvailable)
        Console.WriteLine($"Note: Hayabusa not found under {hayabusaDir} — behavior will be unscored. Run ./setup-tools.ps1.");

    Console.WriteLine($"\nListening on 0.0.0.0:{SandboxProtocol.DefaultPort} (ensure the firewall allows it — see docs/wsb.md)");
    Console.WriteLine($"Launching one sandbox for {samples.Count} sample(s)...\n");

    // Generous accept window: a cold sandbox boot + Sysmon driver install + the self-contained sample's first-run
    // extraction can take a few minutes before the runtime connects, and the boot time is highly variable — a window
    // that is too short costs a whole wasted run, so err long. The watchdog takes over once connected.
    var sandboxInit = new SandboxInitService(runtimeDir, toolsDir);
    var dynamicService = new DynamicDetectorService(sandboxInit, behaviorAnalyzer, acceptTimeout: TimeSpan.FromMinutes(5));
    var results = dynamicService.ScanBatch(samples);

    if (batch)
    {
        PrintBatchResults(results);
    }
    else
    {
        var result = results[0];
        Console.WriteLine($"\n[dynamic] verdict={result.Verdict} score={result.Score:F3}");
        foreach (var v in result.DetectorVerdicts)
            Console.WriteLine($"   {v.Detector}: {v.Score:F3}");
    }
    return 0;
}

var compiler = new CodeCompiler();

var sampleGenerators = new ISampleGenerator[]
{
    new SimpleBenignGenerator(compiler),
    new PowerShellSpawnerGenerator(compiler),
    new FileChurnGenerator(compiler),
    new LoopbackBeaconGenerator(compiler),
    new InertPackerGenerator(compiler),
    new EicarGenerator(),
    new EicarCarrierGenerator(),
    new PackerGenerator(),
    new SelfExtractingPackerGenerator(compiler),
    // new RansomwareGenerator(),   // live payload — author & vet in a sandbox first; see docs/generator.md.
};

var dummyGenerators = new IDummyFileGenerator[]
{
    new DocxGenerator(),
    new XlsxGenerator(),
};

// Generated corpus lives under data/generated (wiped each run, gitignored); committed inputs — the YARA ruleset,
// signature/fuzzy DBs, the EMBER model — sit alongside it under data/ and are never touched by generation.
var outputDirectory = Path.GetFullPath(Path.Combine("data", "generated"));
var generator = new GeneratorService(sampleGenerators, dummyGenerators, outputDirectory);

Console.WriteLine($"Generating corpus into {outputDirectory} ...");
var corpus = await generator.GenerateCorpusAsync();
Console.WriteLine($"Done: {corpus.Count} samples.");
return 0;

// Seed the DBs with the one signature our synthetic corpus legitimately shares with real AV databases: the
// canonical EICAR. ONLY the canonical form — so the exact SHA-256 detector catches a canonical EICAR file but
// misses its whitespace variants (the exact-vs-fuzzy lesson). Idempotent. See EicarGenerator and docs/results.md.
static void SeedEicarSignature(string hashesPath, string fuzzyPath)
{
    var eicar = EicarVariants.Canonical();
    AppendIfMissing(hashesPath, Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(eicar)),
        "# canonical EICAR SHA-256 (seeded — see docs/results.md)");

    if (SsdeepDetector.ComputeHash(eicar) is { } fuzzy)
        AppendIfMissing(fuzzyPath, fuzzy, "# canonical EICAR ssdeep (seeded — scores too low to fire; see docs/results.md)");

    // Seed the EICAR-CARRIER reference ssdeep. Unlike the 68-byte canonical EICAR (which ssdeep caps at ~18), the
    // ~3 KB carrier is large enough to match: this is what lets fuzzy hashing catch the reference and its mild
    // variants while still missing the heavy ones. See EicarCarrier and docs/results.md.
    if (SsdeepDetector.ComputeHash(EicarCarrier.Reference()) is { } carrierFuzzy)
        AppendIfMissing(fuzzyPath, carrierFuzzy, "# EICAR-carrier reference ssdeep (seeded — see docs/results.md)");

    static void AppendIfMissing(string path, string value, string comment)
    {
        if (File.Exists(path) && File.ReadLines(path).Any(l => l.Trim().Equals(value, StringComparison.OrdinalIgnoreCase)))
            return;
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.AppendAllText(path, $"{comment}{Environment.NewLine}{value}{Environment.NewLine}");
    }
}

// First benign sample from the generated manifest that still has its retained source (<stem>.cs), so it can be
// republished self-contained. Returns null if the corpus hasn't been generated.
static string? PickBenignCorpusSample()
{
    var corpusRoot = Path.GetFullPath(Path.Combine("data", "generated"));
    var manifestPath = Path.Combine(corpusRoot, "manifest.json");
    if (!File.Exists(manifestPath))
        return null;

    var entries = JsonSerializer.Deserialize<List<ManifestEntry>>(File.ReadAllText(manifestPath)) ?? [];
    return entries
        .Where(e => !e.Malicious)
        .Select(e => Path.Combine(corpusRoot, e.Path.Replace('/', Path.DirectorySeparatorChar)))
        .FirstOrDefault(exe => File.Exists(exe) && File.Exists(Path.ChangeExtension(exe, ".cs")));
}

// Republish a retained sample source as a self-contained, single-file win-x64 exe that needs no .NET in the sandbox.
// Named after the source stem so a batch's exes (and their scoped logs) stay distinct. One full publish per sample —
// deliberately simple over fast; see docs/wsb.md. Returns the published exe's path.
static string PublishSampleSelfContained(string sourcePath)
{
    var stem = Path.GetFileNameWithoutExtension(sourcePath);
    var work = Directory.CreateTempSubdirectory("swav-sc-").FullName;
    var projDir = Path.Combine(work, "proj");
    Directory.CreateDirectory(projDir);
    File.Copy(sourcePath, Path.Combine(projDir, "Program.cs"));

    // Mirror how CodeCompiler built it: explicit usings (no implicit), nullable on. Output name = the sample stem.
    File.WriteAllText(Path.Combine(projDir, "sample.csproj"),
        $$"""
        <Project Sdk="Microsoft.NET.Sdk">
          <PropertyGroup>
            <OutputType>Exe</OutputType>
            <TargetFramework>net10.0</TargetFramework>
            <AssemblyName>{{stem}}</AssemblyName>
            <Nullable>enable</Nullable>
            <ImplicitUsings>disable</ImplicitUsings>
          </PropertyGroup>
        </Project>
        """);

    var outDir = Path.Combine(work, "out");
    var psi = new ProcessStartInfo("dotnet") { UseShellExecute = false };
    foreach (var arg in new[]
    {
        "publish", Path.Combine(projDir, "sample.csproj"),
        "-c", "Release", "-r", "win-x64", "--self-contained",
        "-p:PublishSingleFile=true", "-o", outDir,
    })
        psi.ArgumentList.Add(arg);

    using var process = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start dotnet publish.");
    process.WaitForExit();
    if (process.ExitCode != 0)
        throw new InvalidOperationException($"Self-contained publish failed for {stem} (exit {process.ExitCode}).");

    return Path.Combine(outDir, stem + ".exe");
}

// All corpus samples that can run in the sandbox (managed, with retained .cs source), with their ground-truth labels.
static List<(string Path, bool? Malicious)> GatherPublishableCorpus()
{
    var corpusRoot = Path.GetFullPath(Path.Combine("data", "generated"));
    var manifestPath = Path.Combine(corpusRoot, "manifest.json");
    if (!File.Exists(manifestPath))
        return [];

    var entries = JsonSerializer.Deserialize<List<ManifestEntry>>(File.ReadAllText(manifestPath)) ?? [];
    return [.. entries
        .Select(e => (Path: Path.Combine(corpusRoot, e.Path.Replace('/', Path.DirectorySeparatorChar)), e.Malicious))
        .Where(x => File.Exists(x.Path) && File.Exists(Path.ChangeExtension(x.Path, ".cs")))
        .Select(x => (x.Path, (bool?)x.Malicious))];
}

// Ground-truth label for an explicit sample path, looked up in the manifest by file name; null if unknown.
static bool? LookupCorpusLabel(string exePath)
{
    var manifestPath = Path.GetFullPath(Path.Combine("data", "generated", "manifest.json"));
    if (!File.Exists(manifestPath))
        return null;
    var entries = JsonSerializer.Deserialize<List<ManifestEntry>>(File.ReadAllText(manifestPath)) ?? [];
    var name = Path.GetFileName(exePath);
    return entries.FirstOrDefault(e => Path.GetFileName(e.Path) == name)?.Malicious;
}

// Per-sample results table plus a labelled confusion summary (for the dynamic batch).
static void PrintBatchResults(IReadOnlyList<ScanResult> results)
{
    Console.WriteLine("\n=== Dynamic batch results ===");
    Console.WriteLine("| Sample | Label | Behavior | Memory | Score | Verdict |");
    Console.WriteLine("|--------|-------|----------|--------|-------|---------|");
    foreach (var r in results)
    {
        var stem = Path.GetFileNameWithoutExtension(r.Sample.Path);
        var label = r.Sample.IsMalicious is bool m ? (m ? "malicious" : "benign") : "?";
        var beh = r.DetectorVerdicts.FirstOrDefault(v => v.Detector == "Behavior")?.Score;
        var mem = r.DetectorVerdicts.FirstOrDefault(v => v.Detector == "Memory")?.Score;
        Console.WriteLine($"| {stem} | {label} | {beh?.ToString("F2") ?? "-"} | {mem?.ToString("F2") ?? "-"} | {r.Score:F3} | {r.Verdict} |");
    }

    var labelled = results.Where(r => r.Sample.IsMalicious is not null).ToList();
    if (labelled.Count == 0)
        return;
    int tp = 0, tn = 0, fp = 0, fn = 0;
    foreach (var r in labelled)
    {
        var deny = r.Verdict == Verdict.Deny;
        if (r.Sample.IsMalicious!.Value) { if (deny) tp++; else fn++; }
        else { if (deny) fp++; else tn++; }
    }
    Console.WriteLine($"\nDynamic verdict over {labelled.Count} labelled sample(s): TP={tp} TN={tn} FP={fp} FN={fn}");
}

internal sealed record ManifestEntry(
    [property: JsonPropertyName("path")] string Path,
    [property: JsonPropertyName("malicious")] bool Malicious,
    [property: JsonPropertyName("generator")] string Generator);
