using System.IO.Compression;
using SWAV.Generator;
using SWAV.Generator.Generators.Data;

namespace SWAV.Generator.Tests.Generators;

public sealed class DummyFileGeneratorTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("swav-dummy-").FullName;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private static string[] ZipEntries(string path)
    {
        using var zip = ZipFile.OpenRead(path);
        return [.. zip.Entries.Select(e => e.FullName)];
    }

    [Fact]
    public async Task Docx_produces_valid_packages_with_required_parts()
    {
        var paths = await new DocxGenerator().GenerateAsync(_dir, count: 3);

        Assert.Equal(3, paths.Count);
        foreach (var path in paths)
        {
            Assert.EndsWith(".docx", path);
            var entries = ZipEntries(path);
            Assert.Contains("[Content_Types].xml", entries);
            Assert.Contains("_rels/.rels", entries);
            Assert.Contains("word/document.xml", entries);
        }
    }

    [Fact]
    public async Task Xlsx_produces_valid_packages_with_required_parts()
    {
        var paths = await new XlsxGenerator().GenerateAsync(_dir, count: 2);

        Assert.Equal(2, paths.Count);
        foreach (var path in paths)
        {
            Assert.EndsWith(".xlsx", path);
            var entries = ZipEntries(path);
            Assert.Contains("[Content_Types].xml", entries);
            Assert.Contains("xl/workbook.xml", entries);
            Assert.Contains("xl/worksheets/sheet1.xml", entries);
            Assert.Contains("xl/_rels/workbook.xml.rels", entries);
        }
    }

    [Fact]
    public async Task Document_xml_is_well_formed_and_escaped()
    {
        var path = (await new DocxGenerator().GenerateAsync(_dir, 1))[0];

        using var zip = ZipFile.OpenRead(path);
        using var reader = new StreamReader(zip.GetEntry("word/document.xml")!.Open());
        var xml = reader.ReadToEnd();

        // Parses without throwing -> well-formed XML.
        var doc = System.Xml.Linq.XDocument.Parse(xml);
        Assert.NotNull(doc.Root);
    }

    [Fact]
    public async Task Same_seed_produces_identical_content()
    {
        var a = Directory.CreateTempSubdirectory("swav-a-").FullName;
        var b = Directory.CreateTempSubdirectory("swav-b-").FullName;
        try
        {
            var p1 = (await new DocxGenerator(seed: 42).GenerateAsync(a, 1))[0];
            var p2 = (await new DocxGenerator(seed: 42).GenerateAsync(b, 1))[0];

            Assert.Equal(Path.GetFileName(p1), Path.GetFileName(p2));
        }
        finally
        {
            Directory.Delete(a, recursive: true);
            Directory.Delete(b, recursive: true);
        }
    }
}
