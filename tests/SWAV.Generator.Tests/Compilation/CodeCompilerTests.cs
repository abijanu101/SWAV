using System.Diagnostics;
using SWAV.Generator.Compilation;

namespace SWAV.Generator.Tests.Compilation;

public sealed class CodeCompilerTests : IDisposable
{
    private readonly string _out = Directory.CreateTempSubdirectory("swav-cc-").FullName;

    public void Dispose() => Directory.Delete(_out, recursive: true);

    [Fact]
    public async Task Compiles_a_real_PE_that_runs()
    {
        const string source = """
            using System;
            Console.WriteLine("swav-ok");
            """;
        var exe = Path.Combine(_out, "Hello.exe");

        await new CodeCompiler().CompileAsync(source, exe);

        // A real PE on disk...
        Assert.True(File.Exists(exe));
        var header = (await File.ReadAllBytesAsync(exe))[..2];
        Assert.Equal("MZ"u8.ToArray(), header);

        // ...with its runtimeconfig...
        Assert.True(File.Exists(Path.ChangeExtension(exe, ".runtimeconfig.json")));

        // ...that actually runs under the shared runtime.
        var psi = new ProcessStartInfo("dotnet", $"\"{exe}\"")
        {
            RedirectStandardOutput = true,
            UseShellExecute = false,
        };
        using var process = Process.Start(psi)!;
        var stdout = await process.StandardOutput.ReadToEndAsync();
        await process.WaitForExitAsync();

        Assert.Equal(0, process.ExitCode);
        Assert.Contains("swav-ok", stdout);
    }

    [Fact]
    public async Task Compilation_is_deterministic()
    {
        const string source = """
            using System;
            Console.WriteLine("same");
            """;
        var compiler = new CodeCompiler();

        // Same output name + same source across two runs = what re-running the generator does. (The assembly name
        // derives from the output file name, so the name must match for the comparison to be meaningful.)
        var run1 = Path.Combine(Directory.CreateTempSubdirectory("det1-").FullName, "Sample.exe");
        var run2 = Path.Combine(Directory.CreateTempSubdirectory("det2-").FullName, "Sample.exe");
        await compiler.CompileAsync(source, run1);
        await compiler.CompileAsync(source, run2);

        // Identical source must yield byte-identical PEs (relies on csc /deterministic).
        Assert.Equal(await File.ReadAllBytesAsync(run1), await File.ReadAllBytesAsync(run2));

        Directory.Delete(Path.GetDirectoryName(run1)!, true);
        Directory.Delete(Path.GetDirectoryName(run2)!, true);
    }

    [Fact]
    public async Task Reports_compiler_errors()
    {
        var ex = await Assert.ThrowsAsync<InvalidOperationException>(
            () => new CodeCompiler().CompileAsync("this is not C#", Path.Combine(_out, "Bad.exe")));
        Assert.Contains("csc failed", ex.Message);
    }
}
