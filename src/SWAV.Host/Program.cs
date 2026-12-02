// TODO: build services from config via ServiceFactory and run SwavHost.
// For now this just runs the corpus generator so we can eyeball the output under data/.
using SWAV.Generator;
using SWAV.Generator.Compilation;
using SWAV.Generator.Generators.Data;
using SWAV.Generator.Generators.Negative;
using SWAV.Generator.Generators.Positive;

var compiler = new CodeCompiler();

var sampleGenerators = new ISampleGenerator[]
{
    new SimpleBenignGenerator(compiler),
    new PowerShellSpawnerGenerator(compiler),
    new FileChurnGenerator(compiler),
    new LoopbackBeaconGenerator(compiler),
    new EicarCarrierGenerator(compiler),
    new PackerGenerator(),
    // new RansomwareGenerator(),   // live payload — author & vet in a sandbox first; see docs/generator.md.
};

var dummyGenerators = new IDummyFileGenerator[]
{
    new DocxGenerator(),
    new XlsxGenerator(),
};

var outputDirectory = Path.GetFullPath("data");
var generator = new GeneratorService(sampleGenerators, dummyGenerators, outputDirectory);

Console.WriteLine($"Generating corpus into {outputDirectory} ...");
var corpus = await generator.GenerateCorpusAsync();
Console.WriteLine($"Done: {corpus.Count} samples.");
return 0;
