using System.Management;
using BootSeal.Core;

namespace BootSeal.Platform;

/// <summary>
/// Virtualization-Based Security / HVCI state via Win32_DeviceGuard. A regression from
/// "running" to "off" matters: HVCI is the containment layer that limits what a kernel
/// implant can do even after it loads.
/// </summary>
public sealed class DeviceGuardSource : IDeviceGuardSource
{
    public DeviceGuardState? Capture()
    {
        using var searcher = new ManagementObjectSearcher(
            @"root\Microsoft\Windows\DeviceGuard",
            "SELECT SecurityServicesRunning, VirtualizationBasedSecurityStatus FROM Win32_DeviceGuard");
        foreach (var obj in searcher.Get())
        {
            var running = (uint[])(obj["SecurityServicesRunning"] ?? Array.Empty<uint>());
            var names = running.Select(ServiceName).Distinct().ToList();
            int vbsStatus = Convert.ToInt32(obj["VirtualizationBasedSecurityStatus"] ?? 0);
            return new DeviceGuardState(vbsStatus, names);
        }
        return null; // class not present (pre-VBS hardware/OS)
    }

    private static string ServiceName(uint id) => id switch
    {
        1 => "Credential Guard",
        2 => "HVCI (Memory Integrity)",
        3 => "System Guard Secure Launch",
        4 => "SMM Firmware Measurement",
        _ => $"Service {id}",
    };
}
