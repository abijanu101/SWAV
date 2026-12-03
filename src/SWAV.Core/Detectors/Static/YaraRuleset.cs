using System.Text;

namespace SWAV.Core.Detectors.Static;

/// <summary>
/// Writes a starter YARA ruleset for <see cref="YaraDetector"/>. Generated at runtime rather than committed,
/// because the EICAR rule embeds the real EICAR string (built here from base64, so the literal never sits in our
/// source or repo) — write it under the Defender-excluded <c>data/</c> tree.
/// </summary>
public static class YaraRuleset
{
    // Canonical EICAR, base64-encoded so the literal bytes never sit contiguously in our assembly.
    private const string EicarBase64 =
        "WDVPIVAlQEFQWzRcUFpYNTQoUF4pN0NDKTd9JEVJQ0FSLVNUQU5EQVJELUFOVElWSVJVUy1URVNULUZJTEUhJEgrSCo=";

    public static void WriteDefault(string path)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);

        var eicar = Encoding.ASCII.GetString(Convert.FromBase64String(EicarBase64));
        // Escape for a YARA double-quoted string literal (EICAR contains a backslash).
        var eicarLiteral = eicar.Replace("\\", "\\\\").Replace("\"", "\\\"");

        var ruleset = $$"""
            rule EICAR_Test_File
            {
                meta:
                    description = "EICAR antivirus test string"
                strings:
                    $eicar = "{{eicarLiteral}}"
                condition:
                    $eicar
            }

            rule SWAV_Packed_Container
            {
                meta:
                    description = "SWAV packer container magic"
                strings:
                    $magic = "SWAVPK01"
                condition:
                    $magic at 0
            }
            """;

        File.WriteAllText(path, ruleset);
    }
}
