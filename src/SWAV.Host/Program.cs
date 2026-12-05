// TODO: build services from config via ServiceFactory and run SwavHost.
// Interim entry: corpus generation (default), EMBER training (train-ember), or a static scan of the corpus (scan).
using System.Text.Json;
using System.Text.Json.Serialization;
using SWAV.Core.Detectors;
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

    // Sample: an explicit path if given, otherwise a throwaway (the stub runtime ignores the sample anyway).
    string samplePath;
    if (dynArgs.Length > 0)
    {
        samplePath = Path.GetFullPath(dynArgs[0]);
        if (!File.Exists(samplePath)) { Console.WriteLine($"Sample not found: {samplePath}"); return 1; }
    }
    else
    {
        samplePath = Path.Combine(Path.GetTempPath(), "swav-dynamic-stub-sample.bin");
        File.WriteAllBytes(samplePath, [0x4D, 0x5A, 0x90, 0x00]);   // harmless stand-in bytes
        Console.WriteLine($"No sample given — using a throwaway at {samplePath}");
    }

    Console.WriteLine($"Listening on 0.0.0.0:{SandboxProtocol.DefaultPort} (ensure the firewall allows it — see docs/wsb.md)");
    Console.WriteLine($"Launching sandbox for: {samplePath}\n");

    var sandboxInit = new SandboxInitService(runtimeDir, toolsDir);
    var dynamicService = new DynamicDetectorService(sandboxInit, acceptTimeout: TimeSpan.FromSeconds(90));
    var result = dynamicService.Scan(new Sample(samplePath));

    Console.WriteLine($"\n[dynamic] verdict={result.Verdict} score={result.Score:F3}");
    foreach (var v in result.DetectorVerdicts)
        Console.WriteLine($"   {v.Detector}: {v.Score:F3}");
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

internal sealed record ManifestEntry(
    [property: JsonPropertyName("path")] string Path,
    [property: JsonPropertyName("malicious")] bool Malicious,
    [property: JsonPropertyName("generator")] string Generator);
