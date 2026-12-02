using SWAV.Generator.Compilation;
using SWAV.Generator.Generators;

namespace SWAV.Generator.Generators.Negative;

// Hard negative: briefly opens a loopback TCP listener, accepts nothing, then closes — the "process opened a
// listening socket" signal a C2 beacon would raise — but bound to 127.0.0.1 with no real network activity. A
// false-positive stress test for the behavioural detector.
public sealed class LoopbackBeaconGenerator(CodeCompiler compiler, int seed = 1)
    : CompiledSampleGenerator(compiler, seed)
{
    public override string Name => "LoopbackBeacon";
    public override SampleCategory Category => SampleCategory.Negative;
    protected override string FileStem => "beacon";
    protected override bool IsMalicious => false;

    protected override string BuildSource(Random random)
        => Template
            .Replace("__PORT__", random.Next(49_152, 65_535).ToString())
            .Replace("__SLEEP__", random.Next(150, 400).ToString());

    private const string Template = """
        using System;
        using System.Net;
        using System.Net.Sockets;
        using System.Threading;

        var listener = new TcpListener(IPAddress.Loopback, __PORT__);
        try
        {
            listener.Start();
            Console.WriteLine("listening on 127.0.0.1:__PORT__");
            Thread.Sleep(__SLEEP__);
        }
        finally
        {
            listener.Stop();
        }
        """;
}
