using System.Text;

namespace SWAV.Core.Detectors.Static;

public static class YaraRuleset
{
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
