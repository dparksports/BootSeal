using System.Runtime.InteropServices;
using BootSeal.Core;

namespace BootSeal.Tpm;

/// <summary>
/// Boot-time evidence straight from the TPM 2.0 via TBS:
///  - ReadPcrs: TPM2_PCR_Read for PCRs 0-7 (SHA-256). Firmware and the boot chain extend
///    these during startup; software running now can read but cannot forge them.
///  - ReadBootMeasuredFiles: Tbsi_Get_TCG_Log -> TcgLogParser. The log carries the
///    per-file digests the chain measured at boot, which is what makes the
///    "tampered since last boot" comparison possible.
/// </summary>
public sealed class TpmEvidence : ITpmEvidenceSource
{
    private const int TpmAlgSha256 = 0x000B;
    private const uint CommandLocalityZero = 0;

    public bool IsAvailable
    {
        get
        {
            try
            {
                using var session = TbsSession.TryOpen();
                return session is not null;
            }
            catch
            {
                return false;
            }
        }
    }

    public PcrBank ReadPcrs()
    {
        using var session = TbsSession.OpenOrThrow("read PCRs");

        // TPM2_PCR_Read, SHA-256, PCRs 0-7 (bitmask 0xFF in the first selection byte).
        byte[] command =
        [
            0x80, 0x01,                   // TPM_ST_NO_SESSIONS
            0x00, 0x00, 0x00, 0x14,       // command size = 20
            0x00, 0x00, 0x01, 0x7E,       // TPM_CC_PCR_Read
            0x00, 0x00, 0x00, 0x01,       // TPML_PCR_SELECTION.count = 1
            0x00, 0x0B,                   // TPM_ALG_SHA256
            0x03,                         // sizeofSelect = 3 bytes
            0xFF, 0x00, 0x00,             // PCRs 0-7 selected
        ];

        var response = session.Submit(command);
        return ParsePcrReadResponse(response);
    }

    public IReadOnlyList<TcgFileDigest> ReadBootMeasuredFiles()
    {
        using var session = TbsSession.OpenOrThrow("read the TCG event log");
        var log = session.GetTcgLog();
        return TcgLogParser.ExtractFileDigests(log, new HashSet<int> { 4, 5 });
    }

    private static PcrBank ParsePcrReadResponse(byte[] response)
    {
        // tag(2) size(4) rc(4) TPML_DIGEST{ count(4), {alg(2)+digest(32)}*count }
        if (response.Length < 14)
            throw new InvalidOperationException("TPM2_PCR_Read response too short.");
        uint rc = BitConverter.ToUInt32(response, 6);
        if (rc != 0)
            throw new InvalidOperationException($"TPM2_PCR_Read failed with rc=0x{rc:X8}.");

        int count = BitConverter.ToInt32(response, 10);
        if (count is < 1 or > 8)
            throw new InvalidOperationException($"TPM2_PCR_Read returned {count} digests; expected 1-8.");

        var values = new Dictionary<int, string>();
        int offset = 14;
        int pcr = 0;
        for (int i = 0; i < count; i++)
        {
            // Advance to the next selected PCR index for each returned digest.
            while (pcr < 8 && (0xFF & (1 << pcr)) == 0) pcr++;
            if (offset + 2 + 32 > response.Length)
                throw new InvalidOperationException("Truncated TPM2_PCR_Read response.");
            ushort alg = BitConverter.ToUInt16(response, offset);
            if (alg != TpmAlgSha256)
                throw new InvalidOperationException($"TPM returned digest algorithm 0x{alg:X4}; SHA-256 expected.");
            values[pcr] = Convert.ToHexString(response, offset + 2, 32);
            offset += 2 + 32;
            pcr++;
        }
        return new PcrBank(values);
    }

    private sealed class TbsSession(IntPtr handle) : IDisposable
    {
        public static TbsSession? TryOpen()
        {
            var parameters = new TbsNative.TbsContextParams2 { Version = 2, AsimilarityLevel = 0 };
            if (TbsNative.Tbsi_Context_Create(ref parameters, out var handle) != TbsNative.TbsSuccess)
                return null;
            return new TbsSession(handle);
        }

        public static TbsSession OpenOrThrow(string action) =>
            TryOpen() ?? throw new InvalidOperationException(
                $"TPM is not available on this machine or session (TBS context could not be opened to {action}). " +
                "BootSeal's boot-time checks require a TPM 2.0.");

        public byte[] Submit(byte[] command)
        {
            var output = new byte[8192];
            uint outputLength = (uint)output.Length;
            uint rc = TbsNative.Tbsip_Submit_Commands(Handle, CommandLocalityZero,
                command, (uint)command.Length, output, ref outputLength);
            if (rc != TbsNative.TbsSuccess)
                throw new InvalidOperationException($"Tbsip_Submit_Commands failed with rc=0x{rc:X8}.");
            return output[..(int)outputLength];
        }

        public byte[] GetTcgLog()
        {
            uint size = 0;
            uint rc = TbsNative.Tbsi_Get_TCG_Log(Handle, IntPtr.Zero, ref size);
            if (rc != TbsNative.TbsSuccess || size == 0)
                throw new InvalidOperationException($"Tbsi_Get_TCG_Log size query failed with rc=0x{rc:X8}.");

            var buffer = Marshal.AllocHGlobal((int)size);
            try
            {
                rc = TbsNative.Tbsi_Get_TCG_Log(Handle, buffer, ref size);
                if (rc != TbsNative.TbsSuccess)
                    throw new InvalidOperationException($"Tbsi_Get_TCG_Log failed with rc=0x{rc:X8}.");
                var log = new byte[size];
                Marshal.Copy(buffer, log, 0, (int)size);
                return log;
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }

        private IntPtr Handle => handle;

        public void Dispose() => TbsNative.Tbsip_Context_Close(handle);
    }
}
