namespace SWAV.Generator.Generators.Data;

/// <summary>Plausible-looking Excel spreadsheets.</summary>
public sealed class XlsxGenerator : IDummyFileGenerator
{
    public string Extension => ".xlsx";

    public Task<IReadOnlyList<string>> GenerateAsync(string directory, int count, CancellationToken cancellationToken = default)
        => throw new NotImplementedException();
}
