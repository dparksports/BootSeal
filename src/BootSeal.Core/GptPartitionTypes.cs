namespace BootSeal.Core;

/// <summary>Friendly names for well-known GPT partition type GUIDs (Microsoft/Intel defined).</summary>
public static class GptPartitionTypes
{
    private static readonly Dictionary<string, string> Map = new(StringComparer.OrdinalIgnoreCase)
    {
        ["c12a7328-f81f-11d2-ba4b-00a0c93ec93b"] = "EFI System",
        ["e3c9e316-0b5c-4db8-b17d-8ca9db18b1d5"] = "Microsoft Reserved (MSR)",
        ["ebd0a0a2-b9e5-4433-87c0-68b6b72699c7"] = "Basic Data",
        ["de94bba4-06d1-4d40-a16a-bfd50179d6ac"] = "Windows Recovery",
        ["5808c8aa-7e8f-42e0-85d2-e1e90434cfb3"] = "Logical Disk Manager Metadata",
        ["af9b60a0-1431-4f62-aa68-3318714a69ad"] = "Logical Disk Manager Data",
        ["e75caf7f-4600-4c0c-aa42-be7bc39c2ea2"] = "Storage Spaces",
        ["558d43c5-a1ac-43c0-aac8-d0245f809c28"] = "Storage Replica",
    };

    public static string Describe(string typeGuid) =>
        Map.TryGetValue(typeGuid, out var name) ? name : "Other";

    public static bool IsKnown(string typeGuid) => Map.ContainsKey(typeGuid);
}
