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
    public async Task Reports_compiler_errors()
    {
        var ex = await Assert.ThrowsAsync<InvalidOperationException>(
            () => new CodeCompiler().CompileAsync("this is not C#", Path.Combine(_out, "Bad.exe")));
        Assert.Contains("csc failed", ex.Message);
    }
}
