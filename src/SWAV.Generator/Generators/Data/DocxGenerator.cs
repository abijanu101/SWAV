namespace SWAV.Generator.Generators.Data;

// Plausible-looking Word documents (invoices, memos, notes) for the decoy directory. Seeded so runs repeat.
public sealed class DocxGenerator(int seed = 1) : IDummyFileGenerator
{
    private static readonly string[] Titles =
        ["Invoice", "Meeting Notes", "Project Proposal", "Status Report", "Memorandum", "Statement of Work"];

    private static readonly string[] Bodies =
    [
        "Please find the agreed figures summarised below for your review and approval.",
        "Action items were assigned to each attendee with a follow-up scheduled for next week.",
        "The scope covers the initial discovery phase and a prototype deliverable.",
        "All milestones remain on track and no blocking risks were identified this cycle.",
        "Kindly remit payment within 30 days of the invoice date to the account on file.",
    ];

    private readonly Random _random = new(seed);

    public string Extension => ".docx";

    public Task<IReadOnlyList<string>> GenerateAsync(string directory, int count, CancellationToken cancellationToken = default)
    {
        Directory.CreateDirectory(directory);
        var paths = new List<string>(count);

        for (var i = 0; i < count; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();

            var title = Titles[_random.Next(Titles.Length)];
            var path = Path.Combine(directory, $"{title.Replace(' ', '_')}_{i + 1:D4}.docx");

            var paragraphs = new List<string>
            {
                $"{title} #{_random.Next(1000, 9999)}",
                $"Date: {DateTime.Today.AddDays(-_random.Next(0, 365)):yyyy-MM-dd}",
            };

            // Enough body to make the file a plausible, non-trivial size (tens of KB) rather than a stub. A unique
            // reference code per paragraph keeps the content from compressing away to almost nothing in the OPC zip.
            var bodyParagraphs = _random.Next(150, 300);
            for (var p = 0; p < bodyParagraphs; p++)
            {
                var sentences = _random.Next(3, 7);
                var text = string.Join(' ', Enumerable.Range(0, sentences).Select(_ => Bodies[_random.Next(Bodies.Length)]));
                paragraphs.Add($"[{Token(_random)}] Ref {_random.Next(100000, 999999)}: {text}");
            }

            MinimalOoxml.WriteDocx(path, paragraphs);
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
