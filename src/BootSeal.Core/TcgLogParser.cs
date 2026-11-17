namespace BootSeal.Core;

/// <summary>
/// Parses a raw TCG event log (the format returned by Tbsi_Get_TCG_Log / persisted under
/// C:\Windows\Logs\MeasuredBoot) and extracts the per-file digests that the firmware and
/// boot manager measured at boot time. Handles both the 1.2 event format and the 2.0
/// format (TPML_DIGEST_VALUES), selected from the TCG_EfiSpecIDEvent header.
///
/// The evidence logic: whatever digests appear here were written during boot, before any
/// post-boot software ran - so "TCG digest vs current file" is a sound since-boot check.
/// Requires a SHA-256-capped log (TPM 2.0); SHA-1-only 1.2 logs cannot be compared
/// against current file hashes, so they are surfaced but not verified.
/// </summary>
public static class TcgLogParser
{
    // Event types that carry a device path pointing at the measured image/config.
    public const uint EvNoAction = 0x00000003;
    public const uint EvEfiBootServicesApplication = 0x80000003;
    public const uint EvEfiBootServicesDriver = 0x80000004;
    public const uint EvEfiRuntimeServicesDriver = 0x80000005;

    // Hash algorithms (TPM_ALG_ID) and their digest sizes in bytes.
    private static readonly Dictionary<ushort, int> DigestSizes = new()
    {
        [0x0004] = 20, // SHA1
        [0x000B] = 32, // SHA256
        [0x000C] = 48, // SHA384
        [0x000D] = 64, // SHA512
        [0x0012] = 32, // SM3_256
    };

    /// <summary>Preferred digest algorithm, strongest first.</summary>
    private static readonly ushort[] PreferredAlgs = [0x000B, 0x000C, 0x000D, 0x0004, 0x0012];

    /// <summary>
    /// Extracts the file digests measured into the given PCRs. Only image/config events
    /// (boot services application/driver, runtime services driver) are considered; one
    /// record per distinct (path, digest) pair.
    /// </summary>
    public static IReadOnlyList<TcgFileDigest> ExtractFileDigests(byte[] log, IReadOnlySet<int> pcrs)
    {
        var results = new List<TcgFileDigest>();
        if (log.Length < 32) return results;

        int offset = 0;

        // First event: TCG_PCR_EVENT (1.2 layout); its payload holds the TCG_EfiSpecIDEvent
        // that tells us whether the rest of the log is 1.2 (single SHA1 digest) or 2.0
        // (TPML_DIGEST_VALUES with multiple algorithms).
        var first = ParseEvent1(log, offset, out var next1);
        if (first is null || first.EventType != EvNoAction) return results;
        bool v2 = SpecIdSaysV2(log, first.DataStart, first.DataLength);
        offset = next1;

        if (!v2)
        {
            // SHA-1-only log: digests cannot be compared against SHA-256 file hashes,
            // but still surface the paths so the caller knows what the boot chain touched.
            foreach (var ev in AllEvents1(log, offset, first))
            {
                if (!pcrs.Contains(ev.PcrIndex) || !IsImageEvent(ev.EventType)) continue;
                results.Add(new TcgFileDigest(NormalizePath(ExtractPath(log, ev.DataStart, ev.DataLength)),
                    "", ev.PcrIndex, ev.EventType));
            }
            return results;
        }

        while (offset < log.Length)
        {
            var ev = ParseEvent2(log, offset, out offset);
            if (ev is null) break;
            if (!pcrs.Contains(ev.PcrIndex) || !IsImageEvent(ev.EventType)) continue;
            var digest = ev.BestDigest(PreferredAlgs);
            if (digest is null) continue;
            var path = NormalizePath(ExtractPath(log, ev.DataStart, ev.DataLength));
            var record = new TcgFileDigest(path, digest, ev.PcrIndex, ev.EventType);
            bool duplicate = results.Any(r =>
                r.Path == record.Path && string.Equals(r.Sha256, record.Sha256, StringComparison.OrdinalIgnoreCase) &&
                r.PcrIndex == record.PcrIndex);
            if (!duplicate) results.Add(record);
        }
        return results;
    }

    private static bool IsImageEvent(uint eventType) =>
        eventType is EvEfiBootServicesApplication or EvEfiBootServicesDriver or EvEfiRuntimeServicesDriver;

    // ---------------------------------------------------------------- event structs

    private sealed class RawEvent1
    {
        public int PcrIndex;
        public uint EventType;
        public int DataStart;
        public int DataLength;
    }

    private sealed class RawEvent2
    {
        public int PcrIndex;
        public uint EventType;
        public Dictionary<ushort, byte[]> Digests = new();
        public int DataStart;
        public int DataLength;

        public string? BestDigest(ushort[] preference)
        {
            foreach (var alg in preference)
                if (Digests.TryGetValue(alg, out var d))
                    return Convert.ToHexString(d);
            return Digests.Count > 0 ? Convert.ToHexString(Digests.Values.First()) : null;
        }
    }

    private static IEnumerable<RawEvent1> AllEvents1(byte[] log, int offset, RawEvent1 first)
    {
        yield return first;
        while (offset < log.Length)
        {
            var ev = ParseEvent1(log, offset, out offset);
            if (ev is null) yield break;
            yield return ev;
        }
    }

    private static RawEvent1? ParseEvent1(byte[] log, int offset, out int next)
    {
        next = offset;
        // PCRIndex(4) EventType(4) SHA1 digest(20) eventDataSize(4) eventData
        if (offset + 32 > log.Length) return null;
        var ev = new RawEvent1
        {
            PcrIndex = BitConverter.ToInt32(log, offset),
            EventType = BitConverter.ToUInt32(log, offset + 4),
            DataStart = offset + 32,
        };
        ev.DataLength = (int)BitConverter.ToUInt32(log, offset + 28);
        if (ev.DataLength < 0 || ev.DataStart + ev.DataLength > log.Length) return null;
        next = ev.DataStart + ev.DataLength;
        return ev;
    }

    private static RawEvent2? ParseEvent2(byte[] log, int offset, out int next)
    {
        next = offset;
        // PCRIndex(4) EventType(4) TPML_DIGEST_VALUES{ count(4), {alg(2)+digest(n)}*count } EventSize(4) Event
        int pos = offset;
        if (pos + 12 > log.Length) return null;
        var ev = new RawEvent2
        {
            PcrIndex = BitConverter.ToInt32(log, pos),
            EventType = BitConverter.ToUInt32(log, pos + 4),
        };
        pos += 8;
        int count = (int)BitConverter.ToUInt32(log, pos);
        pos += 4;
        if (count is < 0 or > 8) return null;
        for (int i = 0; i < count; i++)
        {
            if (pos + 2 > log.Length) return null;
            ushort alg = BitConverter.ToUInt16(log, pos);
            pos += 2;
            if (!DigestSizes.TryGetValue(alg, out var size) || pos + size > log.Length) return null;
            var digest = new byte[size];
            Array.Copy(log, pos, digest, 0, size);
            ev.Digests[alg] = digest;
            pos += size;
        }
        if (pos + 4 > log.Length) return null;
        ev.DataLength = (int)BitConverter.ToUInt32(log, pos);
        pos += 4;
        ev.DataStart = pos;
        if (ev.DataLength < 0 || ev.DataStart + ev.DataLength > log.Length) return null;
        next = ev.DataStart + ev.DataLength;
        return ev;
    }

    private static bool SpecIdSaysV2(byte[] log, int dataStart, int dataLength)
    {
        // TCG_EfiSpecIDEvent: signature[16] platformClass(4) specVersionMinor(1)
        // specVersionMajor(1) errata(1) uintnSize(1) numberOfAlgorithms(4) ...
        // uintnSize == 2 -> events are TCG_PCR_EVENT2. Logs with uintnSize 0/1 keep the 1.2 layout.
        const int uintnSizeOffset = 24;
        if (dataLength < uintnSizeOffset + 8) return false;
        int p = dataStart + uintnSizeOffset;
        byte uintnSize = log[p];
        int numberOfAlgorithms = BitConverter.ToInt32(log, p + 4);
        return uintnSize == 2 && numberOfAlgorithms >= 0;
    }

    /// <summary>
    /// UEFI device paths embed the file path as a NUL-terminated UTF-16LE string
    /// (e.g. "\EFI\Microsoft\Boot\bootmgfw.efi"). Pull out the most path-like string.
    /// </summary>
    internal static string ExtractPath(byte[] log, int dataStart, int dataLength)
    {
        int end = dataStart + dataLength;
        string? best = null;
        int i = dataStart;
        while (i + 1 < end)
        {
            // Find a run of printable UTF-16LE chars (allow only sane ASCII path chars).
            int start = i;
            var sb = new System.Text.StringBuilder();
            while (i + 1 < end)
            {
                char c = (char)(log[i] | (log[i + 1] << 8));
                if (c == '\0') break;
                bool printable = c >= 0x20 && c < 0x7F;
                if (!printable) break;
                sb.Append(c);
                i += 2;
            }
            if (sb.Length > 0)
            {
                string candidate = sb.ToString();
                // Must look like a device-path segment: a separator and at least a
                // plausible name. No '.' requirement - \EFI\Microsoft\Boot\BCD has none.
                bool pathLike = (candidate.Contains('\\') || candidate.Contains('/')) && candidate.Length >= 4;
                if (pathLike && (best is null || candidate.Length > best.Length))
                    best = candidate;
            }
            i += 2;
        }
        return best ?? string.Empty;
    }

    /// <summary>Matches the normalization used for ESP snapshots: lowercase, backslashes, no leading separator.</summary>
    internal static string NormalizePath(string path)
    {
        if (string.IsNullOrEmpty(path)) return string.Empty;
        return path.TrimStart('\\', '/').Replace('/', '\\').ToLowerInvariant();
    }
}
