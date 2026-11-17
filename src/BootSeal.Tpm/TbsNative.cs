using System.Runtime.InteropServices;

namespace BootSeal.Tpm;

/// <summary>Raw tbs.dll interop (TPM Base Services). TPM 2.0 only.</summary>
internal static class TbsNative
{
    public const uint TbsSuccess = 0;

    // TBS_CONTEXT_PARAMS2: version (must be TBS_CONTEXT_VERSION_TWO=2) + asimilarityLevel.
    [StructLayout(LayoutKind.Sequential)]
    public struct TbsContextParams2
    {
        public uint Version;
        public uint AsimilarityLevel;
    }

    [DllImport("tbs.dll")]
    public static extern uint Tbsi_Context_Create(ref TbsContextParams2 contextParams, out IntPtr context);

    [DllImport("tbs.dll")]
    public static extern uint Tbsip_Context_Close(IntPtr context);

    [DllImport("tbs.dll")]
    public static extern uint Tbsip_Submit_Commands(
        IntPtr context, uint locality, byte[] inputBuffer, uint inputLength,
        byte[] outputBuffer, ref uint outputLength);

    [DllImport("tbs.dll")]
    public static extern uint Tbsi_Get_TCG_Log(IntPtr context, IntPtr logBuffer, ref uint logSize);
}
