// TODO: build services from config via ServiceFactory and run SwavHost.
// Interim entry: corpus generation (default), EMBER training (train-ember), or a static scan of the corpus (scan).
using System.Text.Json;
using System.Text.Json.Serialization;
using SWAV.Core.Detectors;
using SWAV.Core.Detectors.Static;
using SWAV.Core.Detectors.Static.Ember;
using SWAV.Core.Models;
using SWAV.Core.Services;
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

    // Order is cheapest/highest-hit first among the definitive detectors: Signature (O(1) hash lookup) → YARA
    // (bounded single-pass scan, catches the most here) → ssdeep (comparison cost grows with the fuzzy DB, lowest
    // hit rate). The deny is a set-union so order is metric-neutral; this just minimises work via the early exit.
    // EMBER (the probabilistic scorer) runs last — it never early-exits.
    var detectors = new IStaticDetector[]
    {
        new SignatureDetector(Path.Combine(dataRoot, "signatures", "hashes.txt")),
        new YaraDetector(rulesPath),
        new SsdeepDetector(Path.Combine(dataRoot, "signatures", "fuzzy.txt")),
        new EmberDetector(Path.Combine(dataRoot, "EMBER", "model.zip")),
    };
    var staticDetector = new StaticDetectorService(detectors);

    var manifest = JsonSerializer.Deserialize<List<ManifestEntry>>(
        await File.ReadAllTextAsync(Path.Combine(corpusRoot, "manifest.json")))!;

    // Hard (definitive) verdict is the only conclusive static decision; the soft EMBER prior rides along on Score
    // and is the seed for the dynamic stage, so we report it separately rather than folding it into the matrix.
    const double priorFloor = 0.5;   // "elevated" = the soft signal leans malicious
    int tp = 0, tn = 0, fp = 0, fn = 0;
    var definitiveHits = new Dictionary<string, int>();
    var deferredMal = new List<double>();
    var deferredBen = new List<double>();

    foreach (var entry in manifest)
    {
        var path = Path.Combine(corpusRoot, entry.Path.Replace('/', Path.DirectorySeparatorChar));
        var result = await staticDetector.ScanAsync(new Sample(path, entry.Malicious));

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

    Console.WriteLine($"Scanned {manifest.Count} samples.");
    Console.WriteLine("Static (definitive) verdict — Deny only on a signature/ssdeep/YARA match; soft EMBER prior deferred:");
    Console.WriteLine($"  TP={tp} TN={tn} FP={fp} FN={fn}   accuracy = {(tp + tn) / (double)manifest.Count:F3}");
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

    var manifest = JsonSerializer.Deserialize<List<ManifestEntry>>(
        await File.ReadAllTextAsync(Path.Combine(corpusRoot, "manifest.json")))!;

    var signature = new SignatureDetector(Path.Combine(dataRoot, "signatures", "hashes.txt"));
    var ssdeep = new SsdeepDetector(Path.Combine(dataRoot, "signatures", "fuzzy.txt"));
    using var yara = new YaraDetector(rulesPath);
    var emberModel = Path.Combine(dataRoot, "EMBER", "model.zip");
    var emberDecider = new EmberDetector(emberModel, deciderThreshold: 0.5);   // EMBER as a hard decider
    var emberScorer = new EmberDetector(emberModel);                           // EMBER as a soft prior

    // Each step adds one component to the previous pipeline; the last two show the EMBER decider→scorer demotion.
    // Components are added cheapest/highest-hit first (Signature → YARA → ssdeep), matching the runtime order.
    (string Label, string Sig, string Yara, string Ssd, string Ember, IStaticDetector[] Detectors)[] steps =
    [
        ("Signature only",    "decider", "absent",  "absent",  "absent",  [signature]),
        ("+ YARA",            "decider", "decider", "absent",  "absent",  [signature, yara]),
        ("+ ssdeep",          "decider", "decider", "decider", "absent",  [signature, yara, ssdeep]),
        ("+ EMBER (decider)", "decider", "decider", "decider", "decider", [signature, yara, ssdeep, emberDecider]),
        ("+ EMBER (scorer)",  "decider", "decider", "decider", "scorer",  [signature, yara, ssdeep, emberScorer]),
    ];

    async Task<(int Tp, int Tn, int Fp, int Fn)> Evaluate(IStaticDetector[] detectors)
    {
        var svc = new StaticDetectorService(detectors);
        int tp = 0, tn = 0, fp = 0, fn = 0;
        foreach (var entry in manifest)
        {
            var path = Path.Combine(corpusRoot, entry.Path.Replace('/', Path.DirectorySeparatorChar));
            var denied = (await svc.ScanAsync(new Sample(path, entry.Malicious))).Verdict == Verdict.Deny;
            if (entry.Malicious) { if (denied) tp++; else fn++; }
            else { if (denied) fp++; else tn++; }
        }
        return (tp, tn, fp, fn);
    }

    Console.WriteLine($"Staircase over {manifest.Count} samples (public SHA-256 DB: {CountDbEntries(Path.Combine(dataRoot, "signatures", "hashes.txt"))} hashes; fuzzy DB: {CountDbEntries(Path.Combine(dataRoot, "signatures", "fuzzy.txt"))} entries):\n");
    Console.WriteLine("| Step | Signature | YARA | ssdeep | EMBER | FPR | FNR | TP/TN/FP/FN |");
    Console.WriteLine("|------|-----------|------|--------|-------|-----|-----|-------------|");
    foreach (var step in steps)
    {
        var (tp, tn, fp, fn) = await Evaluate(step.Detectors);
        var fpr = fp + tn > 0 ? fp / (double)(fp + tn) : 0.0;
        var fnr = fn + tp > 0 ? fn / (double)(fn + tp) : 0.0;
        Console.WriteLine($"| {step.Label} | {step.Sig} | {step.Yara} | {step.Ssd} | {step.Ember} | {fpr:F3} | {fnr:F3} | {tp}/{tn}/{fp}/{fn} |");
    }
    return 0;

    static int CountDbEntries(string path)
        => File.Exists(path) ? File.ReadLines(path).Count(l => l.Trim() is { Length: > 0 } t && !t.StartsWith('#')) : 0;
}

var compiler = new CodeCompiler();

var sampleGenerators = new ISampleGenerator[]
{
    new SimpleBenignGenerator(compiler),
    new PowerShellSpawnerGenerator(compiler),
    new FileChurnGenerator(compiler),
    new LoopbackBeaconGenerator(compiler),
    new InertPackerGenerator(compiler),
    new EicarCarrierGenerator(compiler),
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

internal sealed record ManifestEntry(
    [property: JsonPropertyName("path")] string Path,
    [property: JsonPropertyName("malicious")] bool Malicious,
    [property: JsonPropertyName("generator")] string Generator);
