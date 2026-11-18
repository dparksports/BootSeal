using System.Diagnostics;
using System.Runtime.InteropServices;

namespace BootSeal.Cli;

/// <summary>
/// Critical-verdict surfacing for humans. The boot-time gate (SYSTEM, no desktop session)
/// writes an unacknowledged alert file plus an Application event log entry; the logon task
/// runs `BootSeal alert`, which shows a topmost message box in the user's session and
/// acknowledges the alert on OK. Toasts from WinRT are roadmap.
/// </summary>
public static class Alerts
{
    private static string AlertPath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "BootSeal", "ALERT.txt");

    public static void Raise(string summary)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(AlertPath)!);
            File.WriteAllText(AlertPath, $"{DateTime.UtcNow:u}\r\n{summary}\r\n");
        }
        catch (Exception ex)
        {
            Debug.WriteLine($"alert file failed: {ex.Message}");
        }

        try
        {
            if (!EventLog.SourceExists("BootSeal"))
                EventLog.CreateEventSource("BootSeal", "Application");
            EventLog.WriteEntry("BootSeal", $"BootSeal: {summary}", EventLogEntryType.Error);
        }
        catch
        {
            // Event source creation needs elevation; best-effort only.
        }
    }

    /// <summary>Runs at logon: show any unacknowledged critical alert, then acknowledge it.</summary>
    public static int ShowPending()
    {
        string text;
        try
        {
            if (!File.Exists(AlertPath)) return 0;
            text = File.ReadAllText(AlertPath);
        }
        catch
        {
            return 0;
        }

        MessageBoxW(IntPtr.Zero, text, "BootSeal - tamper alert", 0x30 /* MB_ICONWARNING */ | 0x40000 /* MB_TOPMOST */);

        try
        {
            File.Delete(AlertPath); // acknowledged
        }
        catch { /* shown is enough; next verify re-raises if still critical */ }
        return 2;
    }

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int MessageBoxW(IntPtr hWnd, string text, string caption, uint type);
}
