using System.Diagnostics;
using System.Security.Principal;

namespace BootSeal.Platform;

/// <summary>Small process runner and elevation checks shared by all platform probes.</summary>
public static class ProcessUtil
{
    public static bool IsElevated =>
        new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);

    public static void RequireElevation(string action)
    {
        if (!IsElevated)
            throw new UnauthorizedAccessException(
                $"BootSeal needs administrator rights to {action} (same reason Task Manager asks). Run an elevated terminal and retry.");
    }

    public static (int ExitCode, string StdOut, string StdErr) Run(string fileName, string arguments)
    {
        var psi = new ProcessStartInfo
        {
            FileName = fileName,
            Arguments = arguments,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        using var process = Process.Start(psi) ?? throw new InvalidOperationException($"Failed to start {fileName}.");
        string stdout = process.StandardOutput.ReadToEnd();
        string stderr = process.StandardError.ReadToEnd();
        process.WaitForExit(60_000);
        return (process.ExitCode, stdout, stderr);
    }

    public static string RunOrThrow(string fileName, string arguments, string action)
    {
        var (code, stdout, stderr) = Run(fileName, arguments);
        if (code != 0)
            throw new InvalidOperationException($"{action} failed ({fileName} exited {code}): {stderr.Trim()} {stdout.Trim()}".Trim());
        return stdout;
    }
}
