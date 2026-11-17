using System.Security.Cryptography;
using System.Text.RegularExpressions;
using BootSeal.Core;

namespace BootSeal.Platform;

/// <summary>
/// Captures the Boot Configuration Data: the SHA-256 of the raw BCD store (via
/// `bcdedit /export`, which is a byte-level copy and locale-independent) plus a
/// best-effort parse of `bcdedit /enum all` into readable entries.
/// </summary>
public sealed partial class BcdSource : IBcdSource
{
    public BcdAudit? Capture()
    {
        ProcessUtil.RequireElevation("export and inspect the BCD store");

        var tempStore = Path.Combine(Path.GetTempPath(), $"bootseal-bcd-{Guid.NewGuid():N}.bcd");
        try
        {
            ProcessUtil.RunOrThrow("bcdedit.exe", $"/export \"{tempStore}\"", "Export the BCD store");
            var rawHash = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(tempStore)));

            var output = ProcessUtil.RunOrThrow("bcdedit.exe", "/enum all", "Enumerate the BCD");
            var entries = Parse(output);

            return new BcdAudit(rawHash, entries);
        }
        finally
        {
            try { if (File.Exists(tempStore)) File.Delete(tempStore); }
            catch { /* temp cleanup best-effort */ }
        }
    }

    internal static IReadOnlyDictionary<string, string> Parse(string bcdeditOutput)
    {
        var entries = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        string currentId = "";

        // Matches "identifier              {guid}" and "key                     value".
        foreach (var line in bcdeditOutput.Split('\n'))
        {
            var trimmed = line.TrimEnd('\r');
            if (string.IsNullOrWhiteSpace(trimmed)) continue;

            var match = KeyValueRegex().Match(trimmed);
            if (!match.Success) continue;
            var key = match.Groups[1].Value.Trim();
            var value = match.Groups[2].Value.Trim();
            if (key.Equals("identifier", StringComparison.OrdinalIgnoreCase))
            {
                currentId = value;
                continue;
            }
            if (currentId.Length == 0) continue;
            entries[$"{currentId}::{key}"] = value;
        }
        return entries;
    }

    [GeneratedRegex(@"^(\S+)\s+(.+)$")]
    private static partial Regex KeyValueRegex();
}
