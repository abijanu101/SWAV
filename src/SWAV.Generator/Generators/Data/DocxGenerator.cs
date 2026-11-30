namespace SWAV.Generator.Generators.Data;

/// <summary>Plausible-looking Word documents.</summary>
public sealed class DocxGenerator : IDummyFileGenerator
{
    public string Extension => ".docx";

    public Task<IReadOnlyList<string>> GenerateAsync(string directory, int count, CancellationToken cancellationToken = default)
        => throw new NotImplementedException();
}
