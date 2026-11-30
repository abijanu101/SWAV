using SWAV.Core.Models;

namespace SWAV.Generator.Generators.Negative;

/// <summary>Hard negatives: compiled C that spawns PowerShell, modifies/deletes files and attempts exfiltration without causing harm.</summary>
public sealed class SuspiciousBenignGenerator : ISampleGenerator
{
    public string Name => "SuspiciousBenign";

    public Task<IReadOnlyList<Sample>> GenerateAsync(IReadOnlyList<Sample> corpus, string outputDirectory, CancellationToken cancellationToken = default)
        => throw new NotImplementedException();
}
