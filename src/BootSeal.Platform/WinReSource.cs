using System.Security.Cryptography;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using BootSeal.Core;

namespace BootSeal.Platform;

/// <summary>
/// Captures Windows Recovery state: whether WinRE is enabled, where winre.wim lives,
/// and its SHA-256. WinRE executes with SYSTEM privileges in an offline environment -
/// an implant here runs whenever the user clicks "repair your computer".
/// </summary>
public sealed partial class WinReSource : IWinReSource
{
    public WinReAudit? Capture()
    {
        // reagentc /info works without elevation; hashing winre.wim on its hidden
        // partition requires it, so we degrade gracefully instead of throwing.
        var output = ProcessUtil.RunOrThrow("reagentc.exe", "/info", "Query WinRE status");

        // Status word is localized on non-English systems; when the regex misses we fall
        // back to "Unknown", which the engine tolerates. The location, by contrast, is
        // extracted locale-free from ReAgent.xml (structured XML) with reagentc as fallback.
        var status = StatusRegex().Match(output) is { Success: true } m ? m.Groups[1].Value : "Unknown";
        var location = ReAgentXmlLocation() ?? (LocationRegex().Match(output) is { Success: true } loc ? loc.Groups[1].Value.Trim() : null);

        string? imageHash = null;
        long? imageSize = null;
        if (status.Equals("Enabled", StringComparison.OrdinalIgnoreCase) && location is not null)
        {
            try
            {
                (imageHash, imageSize) = HashWinReImage(location);
            }
            catch (UnauthorizedAccessException)
            {
                throw new UnauthorizedAccessException("Administrator rights are needed to hash winre.wim.");
            }
            catch
            {
                // Leave hash null - the engine treats unknown-but-present as non-critical.
            }
        }

        string? reagentXml = null;
        var reagentPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), @"Recovery\ReAgent.xml");
        if (File.Exists(reagentPath))
        {
            using var fs = File.OpenRead(reagentPath);
            reagentXml = Convert.ToHexString(SHA256.HashData(fs));
        }

        return new WinReAudit(status, location, imageHash, imageSize, reagentXml);
    }

    private static (string Hash, long Size) HashWinReImage(string location)
    {
        // Location forms: "\\?\GLOBALROOT\device\harddisk0\partition4\Recovery\WindowsRE"
        // or a plain "C:\Recovery\WindowsRE" style path.
        var volumeMatch = GlobalRootRegex().Match(location);
        if (volumeMatch.Success)
        {
            var devicePath = $"\\\\?\\GLOBALROOT\\device\\harddisk{volumeMatch.Groups[1].Value}\\partition{volumeMatch.Groups[2].Value}";
            var letter = VolumeMount.AcquireLetter();
            VolumeMount.MountVolume(letter, devicePath);
            try
            {
                return HashFile($@"{letter}:\Recovery\WindowsRE\winre.wim");
            }
            finally
            {
                try { VolumeMount.Unmount(letter); }
                catch { /* best-effort unmount */ }
            }
        }

        var localDir = location.TrimEnd('\\');
        return HashFile(Path.Combine(localDir, "winre.wim"));
    }

    /// <summary>
    /// Locale-free WinRE location from ReAgent.xml (structured XML, no localized text) -
    /// primary source; the reagentc text parse stays as fallback.
    /// </summary>
    private static string? ReAgentXmlLocation()
    {
        try
        {
            var path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), @"Recovery\ReAgent.xml");
            if (!File.Exists(path)) return null;

            var doc = XDocument.Load(path);
            var candidate = doc.Descendants()
                .Select(e => e.Value)
                .Concat(doc.Descendants().Attributes().Select(a => a.Value))
                .FirstOrDefault(v => v.Contains("WindowsRE", StringComparison.OrdinalIgnoreCase) && v.Contains('\\'));
            return candidate is null ? null : candidate.TrimEnd('\\');
        }
        catch
        {
            return null; // malformed or missing XML: fall back to reagentc text
        }
    }

    private static (string Hash, long Size) HashFile(string path)
    {
        if (!File.Exists(path))
            throw new FileNotFoundException($"winre.wim not found at {path}.");
        using var fs = File.OpenRead(path);
        return (Convert.ToHexString(SHA256.HashData(fs)), fs.Length);
    }

    [GeneratedRegex(@"Windows RE status:\s*(\S+)")]
    private static partial Regex StatusRegex();

    [GeneratedRegex(@"Windows RE location:\s*(\S+)")]
    private static partial Regex LocationRegex();

    [GeneratedRegex(@"GLOBALROOT\\device\\harddisk(\d+)\\partition(\d+)")]
    private static partial Regex GlobalRootRegex();
}
