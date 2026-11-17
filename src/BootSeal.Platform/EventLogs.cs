using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using BootSeal.Core;

namespace BootSeal.Platform;

/// <summary>
/// Boot session anchor from the kernel: Microsoft-Windows-Kernel-General event 12
/// (OS start) fires only on a real boot, not on hibernate resume - which is exactly
/// what PCR baselines need, since resume re-extends PCRs along the same chain.
/// Same anchor SystemMonitor's track-boot-clusters used, now feeding the engine.
/// </summary>
public sealed class EventLogBootAnchor : IBootAnchor
{
    private string? _cached;

    public string CurrentBootKey()
    {
        if (_cached is not null) return _cached;

        var query = new EventLogQuery("System", PathType.LogName,
            "*[System[Provider[@Name='Microsoft-Windows-Kernel-General'] and (EventID=12)]]");
        using var reader = new EventLogReader(query);
        EventRecord? latest = null;
        while (reader.ReadEvent() is { } record)
            latest = record; // records arrive oldest-first; keep the last

        _cached = latest is null
            ? $"unknown-{Environment.TickCount64}"
            : $"{latest.TimeCreated?.ToUniversalTime():yyyyMMdd'T'HHmmssfff}Z-{latest.RecordId}";
        return _cached;
    }

    /// <summary>UTC time of the latest boot event; used to window BitLocker log queries.</summary>
    public static DateTime LastBootUtc()
    {
        var query = new EventLogQuery("System", PathType.LogName,
            "*[System[Provider[@Name='Microsoft-Windows-Kernel-General'] and (EventID=12)]]");
        using var reader = new EventLogReader(query);
        EventRecord? latest = null;
        while (reader.ReadEvent() is { } record)
            latest = record;
        return latest?.TimeCreated?.ToUniversalTime() ?? DateTime.UtcNow - TimeSpan.FromHours(1);
    }
}

/// <summary>
/// Counts BitLocker operational events since the last boot. BitLocker validates boot
/// components against TPM-sealed state at every startup; a bootkit that trips that
/// check lands the machine in recovery mode - the recovery event itself is a tamper
/// signal delivered by the OS for free.
/// </summary>
public sealed class BitLockerProbe : IBitLockerProbe
{
    private const string LogName = "Microsoft-Windows-BitLocker/BitLocker Operational";

    public int CountEventsSinceBoot()
    {
        DateTime since = EventLogBootAnchor.LastBootUtc();
        var query = new EventLogQuery(LogName, PathType.LogName,
            $"*[System[TimeCreated[@SystemTime >='{since:yyyy-MM-ddTHH:mm:ss.000Z}']]]");
        using var reader = new EventLogReader(query);
        int count = 0;
        while (reader.ReadEvent() is not null) count++;
        return count;
    }
}
