using System.Text.Json;
using System.Text.Json.Serialization;

namespace BootSeal.Core;

/// <summary>
/// User-declared exceptions to the baseline-free anomaly heuristics, for intentional
/// configurations: dual-boot loaders (\EFI\ubuntu), third-party boot managers, custom
/// partition type GUIDs. Everything else in the scan (writable+executable sections,
/// lookalike names, scripts, MSR inflation, gaps) stays on - an allow-list is trust
/// you declared while calm, not a mute button.
/// </summary>
public sealed record BootAllowList(
    [property: JsonPropertyName("efiFolders")] IReadOnlyList<string> EfiFolders,
    [property: JsonPropertyName("partitionTypeGuids")] IReadOnlyList<string> PartitionTypeGuids)
{
    public static readonly BootAllowList Empty = new([], []);

    public bool AllowsFolder(string name) =>
        EfiFolders.Any(f => string.Equals(f, name, StringComparison.OrdinalIgnoreCase));

    public bool AllowsGuid(string typeGuid) =>
        PartitionTypeGuids.Any(g => string.Equals(g, typeGuid, StringComparison.OrdinalIgnoreCase));
}

/// <summary>Loads/saves allowlist.json from the store directory; malformed files degrade to empty (never silent trust).</summary>
public static class AllowListFile
{
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };

    public static BootAllowList Load(string storeDirectory)
    {
        var path = Path.Combine(storeDirectory, "allowlist.json");
        if (!File.Exists(path)) return BootAllowList.Empty;
        try
        {
            return JsonSerializer.Deserialize<BootAllowList>(File.ReadAllText(path), JsonOpts) ?? BootAllowList.Empty;
        }
        catch
        {
            // A corrupt allow-list must never widen what gets flagged away silently.
            return BootAllowList.Empty;
        }
    }

    public static void Save(string storeDirectory, BootAllowList list)
    {
        Directory.CreateDirectory(storeDirectory);
        File.WriteAllText(Path.Combine(storeDirectory, "allowlist.json"),
            JsonSerializer.Serialize(list, JsonOpts));
    }
}
