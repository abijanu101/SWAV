using System.Diagnostics;

namespace SWAV.Generator.Compilation;

// Compiles a single C# source string into a runnable, framework-dependent managed PE (an .exe assembly plus its
// .runtimeconfig.json) using the .NET SDK's bundled Roslyn compiler (csc). No NuGet dependency and no native
// toolchain: the sample is a real PE the static detectors can analyse, and it runs under `dotnet sample.exe` in
// the sandbox for the dynamic detectors.
//
// Paths (csc, the reference pack, the runtime version) are discovered from the running runtime, so this tracks
// whatever SDK built it rather than hard-coding a version.
public sealed class CodeCompiler
{
    private readonly string _cscPath;
    private readonly IReadOnlyList<string> _referencePaths;
    private readonly string _frameworkVersion;   // e.g. "10.0.0" for the runtimeconfig

    public CodeCompiler()
    {
        // typeof(object) lives in the shared runtime dir: <root>/dotnet/shared/Microsoft.NETCore.App/<ver>.
        var runtimeDir = Path.GetDirectoryName(typeof(object).Assembly.Location)
            ?? throw new InvalidOperationException("Cannot locate the .NET runtime directory.");
        var dotnetRoot = Directory.GetParent(runtimeDir)?.Parent?.Parent?.FullName
            ?? throw new InvalidOperationException("Cannot locate the dotnet root.");

        _cscPath = LatestVersioned(Path.Combine(dotnetRoot, "sdk"), "Roslyn", "bincore", "csc.dll")
            ?? throw new InvalidOperationException("Cannot locate csc.dll under the SDK.");

        var tfm = $"net{Environment.Version.Major}.{Environment.Version.Minor}";
        var refDir = LatestVersionedDir(Path.Combine(dotnetRoot, "packs", "Microsoft.NETCore.App.Ref"), "ref", tfm);
        // Fall back to the live runtime assemblies if the ref pack isn't installed — they compile too.
        _referencePaths = [.. Directory.GetFiles(refDir ?? runtimeDir, "*.dll")];

        _frameworkVersion = $"{Environment.Version.Major}.{Environment.Version.Minor}.0";
    }

    // Compiles source into outputExePath (…/foo.exe) and writes foo.runtimeconfig.json beside it. Returns outputExePath.
    public async Task<string> CompileAsync(string source, string outputExePath, CancellationToken cancellationToken = default)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(outputExePath)!);

        var sourcePath = Path.Combine(Path.GetTempPath(), $"swav_src_{Guid.NewGuid():N}.cs");
        await File.WriteAllTextAsync(sourcePath, source, cancellationToken);
        try
        {
            var psi = new ProcessStartInfo("dotnet")
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
            };
            psi.ArgumentList.Add(_cscPath);
            psi.ArgumentList.Add("/nologo");
            psi.ArgumentList.Add("/target:exe");
            psi.ArgumentList.Add("/optimize+");
            psi.ArgumentList.Add("/nullable:enable");
            // Reproducible output: without this csc stamps a random MVID and a build timestamp, so identical
            // source would produce different bytes each run and break the seed-determinism guarantee.
            psi.ArgumentList.Add("/deterministic");
            psi.ArgumentList.Add($"/out:{outputExePath}");
            foreach (var reference in _referencePaths)
                psi.ArgumentList.Add($"/reference:{reference}");
            psi.ArgumentList.Add(sourcePath);

            using var process = Process.Start(psi)
                ?? throw new InvalidOperationException("Failed to start the C# compiler.");

            var stdout = process.StandardOutput.ReadToEndAsync(cancellationToken);
            var stderr = process.StandardError.ReadToEndAsync(cancellationToken);
            await process.WaitForExitAsync(cancellationToken);

            if (process.ExitCode != 0)
                throw new InvalidOperationException(
                    $"csc failed ({process.ExitCode}):\n{await stdout}\n{await stderr}");

            await File.WriteAllTextAsync(RuntimeConfigPath(outputExePath), RuntimeConfig(_frameworkVersion), cancellationToken);
            return outputExePath;
        }
        finally
        {
            File.Delete(sourcePath);
        }
    }

    private static string RuntimeConfigPath(string exePath)
        => Path.ChangeExtension(exePath, ".runtimeconfig.json");

    private static string RuntimeConfig(string frameworkVersion) =>
        $$"""
        {
          "runtimeOptions": {
            "tfm": "net{{Environment.Version.Major}}.{{Environment.Version.Minor}}",
            "framework": { "name": "Microsoft.NETCore.App", "version": "{{frameworkVersion}}" },
            "rollForward": "LatestMinor"
          }
        }
        """;

    // Latest versioned subdirectory of root, then the given trailing segments; null if nothing matches.
    private static string? LatestVersioned(string root, params string[] trailing)
    {
        var dir = LatestVersionedDir(root);
        if (dir is null) return null;
        var candidate = Path.Combine([dir, .. trailing]);
        return File.Exists(candidate) ? candidate : null;
    }

    private static string? LatestVersionedDir(string root, params string[] trailing)
    {
        if (!Directory.Exists(root)) return null;

        var best = Directory.GetDirectories(root)
            .Select(d => (Dir: d, Version: ParseVersion(Path.GetFileName(d))))
            .Where(x => x.Version is not null)
            .OrderBy(x => x.Version)
            .LastOrDefault();

        if (best.Dir is null) return null;
        var candidate = Path.Combine([best.Dir, .. trailing]);
        return Directory.Exists(candidate) ? candidate : null;
    }

    private static Version? ParseVersion(string name)
        => Version.TryParse(name, out var version) ? version : null;
}
