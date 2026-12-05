// SWAV host — the full detection pipeline (static → dynamic), with two modes:
//
//   scan [--fresh]     Run every corpus sample through the whole pipeline and print a confusion-matrix report.
//                      Generates the corpus first if it's missing (or always, with --fresh).
//   <file>             Run one file through the whole pipeline and print its verdict and per-detector breakdown.
//
// Plus one setup utility (the EMBER model is gitignored, so it has to be buildable):
//
//   train-ember <features.jsonl> [model.zip]   Train the EMBER model from a feature dataset.
//
// Everything here is synchronous: the static and dynamic stages are sequential by design (only the in-sandbox runtime
// is concurrent), and the one async dependency — the generator's parallel csc fan-out — is bridged at a single point.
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
using SWAV.Generator.Generators;
using SWAV.Generator.Generators.Data;
using SWAV.Generator.Generators.Negative;
using SWAV.Generator.Generators.Positive;

var dataRoot = Path.GetFullPath("data");
var corpusRoot = Path.Combine(dataRoot, "generated");

return args switch
{
    ["train-ember", var jsonl, .. var rest] => TrainEmber(jsonl, rest),
    ["scan", .. var scanArgs] => RunScan(scanArgs),
    [var path, ..] when !IsReservedCommand(path) => RunFile(path),
    _ => Usage(),
};

static bool IsReservedCommand(string arg) => arg is "scan" or "train-ember";

int Usage()
{
    Console.WriteLine("""
        SWAV — usage:
          scan [--fresh]     full pipeline over the whole corpus, with an evaluation report
          <file>             full pipeline on a single file
          train-ember <features.jsonl> [model.zip]   (setup) rebuild the EMBER model
        """);
    return 1;
}

// ---------------------------------------------------------------------------------------------------------------------
// Mode: scan — the whole corpus through the full pipeline.
// ---------------------------------------------------------------------------------------------------------------------
int RunScan(string[] scanArgs)
{
    EnsureStaticInputs();
    if (scanArgs.Contains("--fresh") || !File.Exists(Path.Combine(corpusRoot, "manifest.json")))
        GenerateCorpus();

    var manifest = JsonSerializer.Deserialize<List<ManifestEntry>>(
        File.ReadAllText(Path.Combine(corpusRoot, "manifest.json")))!;

    // Skip any sample missing on disk — real-time AV quarantines the raw EICAR files unless data/ is excluded.
    var present = manifest
        .Where(e => File.Exists(CorpusPath(e)))
        .ToList();
    if (present.Count < manifest.Count)
        Console.WriteLine($"WARNING: {manifest.Count - present.Count} sample(s) absent from disk — likely AV-quarantined. "
                        + $"Exclude data/ from Defender so every row is real. Scanning the {present.Count} present.\n");

    var staticService = BuildStaticService();
    var paths = present.Select(CorpusPath).ToArray();

    // Static over every present sample. A definitive static match (signature/YARA) already convicts — those samples do
    // not need the sandbox; the rest carry their EMBER posterior forward as the dynamic stage's prior.
    var statics = present
        .Select((e, i) => staticService.Scan(new Sample(paths[i], e.Malicious)))
        .ToArray();
    var finals = (ScanResult[])statics.Clone();

    // Dynamic over the samples that (a) static didn't already convict and (b) can actually run in the sandbox (managed,
    // with their retained .cs). One sandbox boot scores the whole batch; each sample starts from its own static prior.
    var (dynamicService, skipReason) = BuildDynamicService();
    var candidates = Enumerable.Range(0, present.Count)
        .Where(i => statics[i].Verdict != Verdict.Deny && HasManagedSource(paths[i]))
        .ToList();

    if (dynamicService is null)
        Console.WriteLine($"[scan] dynamic stage skipped ({skipReason}) — static-only verdicts for the deferred samples.");
    else if (candidates.Count == 0)
        Console.WriteLine("[scan] no sandbox-runnable samples deferred to the dynamic stage.");
    else
    {
        Console.WriteLine($"Preparing {candidates.Count} sample(s) for the sandbox...");
        var runnables = candidates.Select(i => PublishSampleSelfContained(Path.ChangeExtension(paths[i], ".cs"))).ToList();
        var samples = candidates.Select((i, k) => new Sample(runnables[k], present[i].Malicious)).ToList();
        var priors = candidates.Select(i => statics[i].Score).ToList();

        Console.WriteLine($"\nListening on 0.0.0.0:{SandboxProtocol.DefaultPort} (ensure the firewall allows it — see docs/wsb.md)");
        Console.WriteLine($"Launching one sandbox for {samples.Count} sample(s)...\n");

        var dynamicResults = dynamicService.ScanBatch(samples, priors);
        for (var k = 0; k < candidates.Count; k++)
            finals[candidates[k]] = Fuse(statics[candidates[k]], dynamicResults[k]);
    }

    PrintScanTable(present, statics, finals);

    var report = new EvaluatorService().Evaluate(finals);
    Console.WriteLine($"\nFull-pipeline verdict over {report.Total} labelled sample(s):");
    Console.WriteLine($"  TP={report.TruePositives} TN={report.TrueNegatives} FP={report.FalsePositives} FN={report.FalseNegatives}");
    Console.WriteLine($"  accuracy = {report.Accuracy:F3}   FPR = {report.FalsePositiveRate:F3}   FNR = {report.FalseNegativeRate:F3}");
    return 0;
}

// ---------------------------------------------------------------------------------------------------------------------
// Mode: single file — one file through the full pipeline.
// ---------------------------------------------------------------------------------------------------------------------
int RunFile(string fileArg)
{
    var path = Path.GetFullPath(fileArg);
    if (!File.Exists(path)) { Console.WriteLine($"File not found: {path}"); return 1; }

    EnsureStaticInputs();
    var label = LookupCorpusLabel(path);
    var staticResult = BuildStaticService().Scan(new Sample(path, label));
    var final = staticResult;

    if (staticResult.Verdict == Verdict.Deny)
    {
        Console.WriteLine("[scan] static stage convicted — skipping the dynamic stage.");
    }
    else
    {
        var sourcePath = Path.ChangeExtension(path, ".cs");
        var runnable = File.Exists(sourcePath) ? sourcePath
                     : path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? path
                     : null;   // not a managed sample and not an exe — the sandbox can't run it

        (DynamicDetectorService? dynamicService, string skipReason) =
            runnable is null ? (null, "not an executable") : BuildDynamicService();
        if (dynamicService is null)
        {
            Console.WriteLine($"[scan] dynamic stage skipped ({skipReason}) — static-only verdict.");
        }
        else
        {
            var exe = runnable!.EndsWith(".cs", StringComparison.OrdinalIgnoreCase)
                ? PublishSampleSelfContained(runnable) : runnable;
            Console.WriteLine($"\nListening on 0.0.0.0:{SandboxProtocol.DefaultPort} (ensure the firewall allows it — see docs/wsb.md)");
            Console.WriteLine("Launching the sandbox...\n");
            final = Fuse(staticResult, dynamicService.Scan(new Sample(exe, label), staticResult.Score));
        }
    }

    Console.WriteLine($"\n{Path.GetFileName(path)} — verdict={final.Verdict} score={final.Score:F3}"
                    + (label is bool m ? $"  (label: {(m ? "malicious" : "benign")})" : ""));
    foreach (var v in final.DetectorVerdicts)
        Console.WriteLine($"   {v.Detector,-10}: {v.Score:F3} ({v.Kind})");
    return 0;
}

// ---------------------------------------------------------------------------------------------------------------------
// Setup utility: EMBER model training.
// ---------------------------------------------------------------------------------------------------------------------
int TrainEmber(string jsonlPath, string[] rest)
{
    var modelOut = rest.Length > 0 ? rest[0] : Path.Combine(dataRoot, "EMBER", "model.zip");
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

// ---------------------------------------------------------------------------------------------------------------------
// Pipeline building blocks.
// ---------------------------------------------------------------------------------------------------------------------

// The static stage: Signature → ssdeep → YARA (definitive deciders) then EMBER as a soft scorer. The soft EMBER
// posterior is the prior the dynamic stage starts from.
StaticDetectorService BuildStaticService()
{
    var rulesPath = Path.Combine(dataRoot, "signatures", "rules.yar");
    return new StaticDetectorService(
    [
        new SignatureDetector(Path.Combine(dataRoot, "signatures", "hashes.txt")),
        new SsdeepDetector(Path.Combine(dataRoot, "signatures", "fuzzy.txt")),
        new YaraDetector(rulesPath),
        new EmberDetector(Path.Combine(dataRoot, "EMBER", "model.zip")),   // scorer (soft prior), never a hard decider
    ]);
}

// The dynamic stage, or null (with a reason) when it can't run — the vanilla sandbox has no .NET, so SWAV.Runtime must
// be published self-contained first. Behavior (Hayabusa) and memory (Volatility) degrade to "unscored" on their own if
// their tools are absent.
(DynamicDetectorService? Service, string Reason) BuildDynamicService()
{
    var runtimeDir = Path.GetFullPath(Path.Combine("artifacts", "runtime"));
    var runtimeExe = Path.Combine(runtimeDir, SandboxPaths.RuntimeExe);
    if (!File.Exists(runtimeExe))
        return (null, "SWAV.Runtime not published — run: dotnet publish src/SWAV.Runtime -c Release -r win-x64 --self-contained -o artifacts/runtime");

    var toolsDir = Path.GetFullPath(Path.Combine("data", "tools"));
    var behaviorAnalyzer = new BehaviorAnalyzer(Path.Combine(toolsDir, "hayabusa"), Console.WriteLine);
    var memoryAnalyzer = new MemoryAnalyzer(Path.Combine(toolsDir, "volatility"), Console.WriteLine,
        Path.GetFullPath(Path.Combine("artifacts", "memory-dev", "malfind.csv")));

    // Generous accept window: a cold sandbox boot + Sysmon install + the sample's first-run extraction can take minutes.
    var sandboxInit = new SandboxInitService(runtimeDir, toolsDir);
    return (new DynamicDetectorService(sandboxInit, behaviorAnalyzer, memoryAnalyzer, acceptTimeout: TimeSpan.FromMinutes(5)), "");
}

// Merge a sample's static and dynamic results into one: the dynamic stage's fused score/verdict (it started from the
// static prior), carrying the original labelled sample and the full list of detector contributions for display.
static ScanResult Fuse(ScanResult staticResult, ScanResult dynamicResult)
    => new(staticResult.Sample, dynamicResult.Verdict,
           [.. staticResult.DetectorVerdicts, .. dynamicResult.DetectorVerdicts], dynamicResult.Score);

static bool HasManagedSource(string exePath) => File.Exists(Path.ChangeExtension(exePath, ".cs"));

string CorpusPath(ManifestEntry e) => Path.Combine(corpusRoot, e.Path.Replace('/', Path.DirectorySeparatorChar));

void PrintScanTable(List<ManifestEntry> present, ScanResult[] statics, ScanResult[] finals)
{
    Console.WriteLine("\n=== Full-pipeline results ===");
    Console.WriteLine("| Sample | Label | Static | Behavior | Memory | Score | Verdict |");
    Console.WriteLine("|--------|-------|--------|----------|--------|-------|---------|");
    for (var i = 0; i < present.Count; i++)
    {
        var stem = Path.GetFileNameWithoutExtension(present[i].Path);
        var label = present[i].Malicious ? "malicious" : "benign";
        var beh = finals[i].DetectorVerdicts.FirstOrDefault(v => v.Detector == "Behavior")?.Score;
        var mem = finals[i].DetectorVerdicts.FirstOrDefault(v => v.Detector == "Memory")?.Score;
        Console.WriteLine($"| {stem} | {label} | {statics[i].Score:F2} | {beh?.ToString("F2") ?? "-"} "
                        + $"| {mem?.ToString("F2") ?? "-"} | {finals[i].Score:F3} | {finals[i].Verdict} |");
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Corpus generation (bridged to the async generator at this single synchronous point) and its static inputs.
// ---------------------------------------------------------------------------------------------------------------------
void GenerateCorpus()
{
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
    }
    // Hand-authored one-off samples: write the C# in InlineSamples and it's compiled and wired like the rest.
    .Concat(InlineSamples.All(compiler)).ToArray();

    var dummyGenerators = new IDummyFileGenerator[] { new DocxGenerator(), new XlsxGenerator() };

    var generator = new GeneratorService(sampleGenerators, dummyGenerators, corpusRoot);
    Console.WriteLine($"Generating corpus into {corpusRoot} ...");
    // The host is synchronous; the generator fans csc out across cores internally. Bridge it here, once.
    var corpus = generator.GenerateCorpusAsync().GetAwaiter().GetResult();
    Console.WriteLine($"Done: {corpus.Count} samples.\n");
}

// Write the committed static inputs the detectors need: the YARA ruleset and the seeded EICAR signatures.
void EnsureStaticInputs()
{
    var rulesPath = Path.Combine(dataRoot, "signatures", "rules.yar");
    YaraRuleset.WriteDefault(rulesPath);
    SeedEicarSignature(Path.Combine(dataRoot, "signatures", "hashes.txt"), Path.Combine(dataRoot, "signatures", "fuzzy.txt"));
}

// Seed the DBs with the one signature our synthetic corpus legitimately shares with real AV databases: the canonical
// EICAR. ONLY the canonical form — so the exact SHA-256 detector catches a canonical EICAR file but misses its
// whitespace variants (the exact-vs-fuzzy lesson). Idempotent. See EicarGenerator and docs/results.md.
static void SeedEicarSignature(string hashesPath, string fuzzyPath)
{
    var eicar = EicarVariants.Canonical();
    AppendIfMissing(hashesPath, Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(eicar)),
        "# canonical EICAR SHA-256 (seeded — see docs/results.md)");

    if (SsdeepDetector.ComputeHash(eicar) is { } fuzzy)
        AppendIfMissing(fuzzyPath, fuzzy, "# canonical EICAR ssdeep (seeded — scores too low to fire; see docs/results.md)");

    // Seed the EICAR-CARRIER reference ssdeep. Unlike the 68-byte canonical EICAR (which ssdeep caps at ~18), the
    // ~3 KB carrier is large enough to match: this is what lets fuzzy hashing catch the reference and its mild variants.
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

// Ground-truth label for a file path, looked up in the manifest by file name; null if unknown (e.g. an ad-hoc file).
bool? LookupCorpusLabel(string exePath)
{
    var manifestPath = Path.Combine(corpusRoot, "manifest.json");
    if (!File.Exists(manifestPath))
        return null;
    var entries = JsonSerializer.Deserialize<List<ManifestEntry>>(File.ReadAllText(manifestPath)) ?? [];
    var name = Path.GetFileName(exePath);
    return entries.FirstOrDefault(e => Path.GetFileName(e.Path) == name)?.Malicious;
}

internal sealed record ManifestEntry(
    [property: JsonPropertyName("path")] string Path,
    [property: JsonPropertyName("malicious")] bool Malicious,
    [property: JsonPropertyName("generator")] string Generator);
