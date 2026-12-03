namespace SWAV.Generator.Generators;

// The suspicious-but-harmless behaviours shared by the hard-negative generators (where they run in the open) and
// by the self-extracting packer (where the same behaviour is hidden inside a stub). Each builds a compilable C#
// program; the seeded Random varies per-sample constants so samples differ on disk without changing behaviour.
public static class SuspiciousBehaviors
{
    public sealed record Behavior(string Key, Func<Random, string> BuildSource);

    public static readonly Behavior PowerShellSpawn = new("ps", BuildPowerShellSpawn);
    public static readonly Behavior FileChurn = new("churn", BuildFileChurn);
    public static readonly Behavior LoopbackBeacon = new("beacon", BuildLoopbackBeacon);

    public static readonly IReadOnlyList<Behavior> All = [PowerShellSpawn, FileChurn, LoopbackBeacon];

    private static string BuildPowerShellSpawn(Random random)
        => PowerShellSpawnTemplate.Replace("__TOKEN__", random.Next(100_000, 999_999).ToString());

    private static string BuildFileChurn(Random random)
        => FileChurnTemplate
            .Replace("__TAG__", random.Next(100_000, 999_999).ToString())
            .Replace("__ROUNDS__", random.Next(30, 80).ToString());

    private static string BuildLoopbackBeacon(Random random)
        => LoopbackBeaconTemplate
            .Replace("__PORT__", random.Next(49_152, 65_535).ToString())
            .Replace("__SLEEP__", random.Next(150, 400).ToString());

    private const string PowerShellSpawnTemplate = """
        using System;
        using System.Diagnostics;

        var psi = new ProcessStartInfo("powershell",
            "-NoProfile -NonInteractive -Command \"Write-Output 'benign-__TOKEN__'\"")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        using var p = Process.Start(psi);
        p?.WaitForExit();
        Console.WriteLine("spawned __TOKEN__");
        """;

    private const string FileChurnTemplate = """
        using System;
        using System.IO;

        string work = Path.Combine(Path.GetTempPath(), "swav_churn___TAG__");
        Directory.CreateDirectory(work);
        try
        {
            for (int i = 0; i < __ROUNDS__; i++)
            {
                string f = Path.Combine(work, $"f{i}.dat");
                File.WriteAllText(f, Guid.NewGuid().ToString());
                File.AppendAllText(f, "rewritten");
                File.Delete(f);
            }
            Console.WriteLine("churn done");
        }
        finally
        {
            try { Directory.Delete(work, true); } catch { }
        }
        """;

    private const string LoopbackBeaconTemplate = """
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
