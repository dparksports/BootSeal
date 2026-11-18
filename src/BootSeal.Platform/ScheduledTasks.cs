using System.Diagnostics;

namespace BootSeal.Platform;

/// <summary>
/// Registers BootSeal as two scheduled tasks via schtasks:
///   - "BootSeal" (ONSTART, SYSTEM): the integrity gate, runs verify right after boot,
///     before the user launches anything; writes history and raises alerts.
///   - "BootSeal Alert" (ONLOGON, current user, non-elevated): shows the alert dialog if
///     the boot-time gate found a critical verdict - toasts from SYSTEM have no session,
///     so the user session is where the user actually sees it.
/// </summary>
public static class ScheduledTasks
{
    public const string GateTaskName = "BootSeal";
    public const string AlertTaskName = "BootSeal Alert";

    public static bool CreateBoth(string selfExe)
    {
        var ok = true;

        // Gate: at boot, as SYSTEM.
        var gate = ProcessUtil.Run("schtasks.exe",
            $"/Create /F /TN \"{GateTaskName}\" /TR \"\\\"{selfExe}\\\" verify\" /SC ONSTART /RU SYSTEM");
        if (gate.ExitCode != 0)
        {
            Console.Error.WriteLine($"gate task failed: {gate.StdErr.Trim()} {gate.StdOut.Trim()}");
            ok = false;
        }

        // Visibility: at logon, as this user, without elevation (a plain desktop alert).
        var user = $"{Environment.UserDomainName}\\{Environment.UserName}";
        var alert = ProcessUtil.Run("schtasks.exe",
            $"/Create /F /TN \"{AlertTaskName}\" /TR \"\\\"{selfExe}\\\" alert\" /SC ONLOGON /RU \"{user}\"");
        if (alert.ExitCode != 0)
        {
            Console.Error.WriteLine($"alert task failed: {alert.StdErr.Trim()} {alert.StdOut.Trim()}");
            ok = false;
        }

        return ok;
    }

    public static void DeleteBoth()
    {
        ProcessUtil.Run("schtasks.exe", $"/Delete /F /TN \"{GateTaskName}\"");
        ProcessUtil.Run("schtasks.exe", $"/Delete /F /TN \"{AlertTaskName}\"");
    }

    public static (bool Gate, bool Alert) QueryBoth()
    {
        var gate = ProcessUtil.Run("schtasks.exe", $"/Query /TN \"{GateTaskName}\"");
        var alert = ProcessUtil.Run("schtasks.exe", $"/Query /TN \"{AlertTaskName}\"");
        return (gate.ExitCode == 0, alert.ExitCode == 0);
    }
}
