namespace SWAV.Generator.Generators.Data;

// Plausible-looking Excel spreadsheets (budgets, inventories) for the decoy directory. Seeded so runs repeat.
public sealed class XlsxGenerator(int seed = 2) : IDummyFileGenerator
{
    private static readonly string[] Titles = ["Budget", "Inventory", "Timesheet", "Expenses", "Price List"];

    private static readonly string[] Items =
        ["Office supplies", "Travel", "Software licences", "Consulting", "Hardware", "Utilities", "Marketing"];

    private readonly Random _random = new(seed);

    public string Extension => ".xlsx";

    public Task<IReadOnlyList<string>> GenerateAsync(string directory, int count, CancellationToken cancellationToken = default)
    {
        Directory.CreateDirectory(directory);
        var paths = new List<string>(count);

        for (var i = 0; i < count; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();

            var title = Titles[_random.Next(Titles.Length)];
            var path = Path.Combine(directory, $"{title.Replace(' ', '_')}_{i + 1:D4}.xlsx");

            var rows = new List<string> { $"{title} {DateTime.Today.Year}" };
            // Enough rows to make the file a plausible, non-trivial size rather than a stub. A unique code per row
            // keeps the content from compressing away to almost nothing in the OPC zip.
            var lineCount = _random.Next(400, 900);
            for (var r = 0; r < lineCount; r++)
            {
                rows.Add($"{Items[_random.Next(Items.Length)]} {r + 1} [{Token(_random)}]: {_random.Next(100, 10000)}");
            }

            MinimalOoxml.WriteXlsx(path, rows);
            paths.Add(path);
        }

        return Task.FromResult<IReadOnlyList<string>>(paths);
    }

    // A seeded, high-entropy hex token so content stays reproducible yet resists OPC-zip compression.
    private static string Token(Random random)
    {
        var buffer = new byte[16];
        random.NextBytes(buffer);
        return Convert.ToHexStringLower(buffer);
    }
}
