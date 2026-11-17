using System.Security.Cryptography;
using System.Text;
using BootSeal.Core;
using Xunit;

namespace BootSeal.Tests;

public class TcgLogParserTests
{
    /// <summary>Builds a TCG_EfiSpecIDEvent header declaring a 2.0-format (TPML_DIGEST_VALUES) log.</summary>
    private static byte[] SpecIdEvent()
    {
        var data = new List<byte>();
        data.AddRange(Encoding.ASCII.GetBytes("Spec ID Event03\0")); // 16-byte signature
        data.AddRange(BitConverter.GetBytes((uint)0));               // platformClass
        data.Add(0);                                                 // specVersionMinor
        data.Add(2);                                                 // specVersionMajor
        data.Add(0);                                                 // errata
        data.Add(2);                                                 // uintnSize == 2 -> EVENT2 layout
        data.AddRange(BitConverter.GetBytes((uint)2));               // numberOfAlgorithms
        data.AddRange(BitConverter.GetBytes((ushort)0x0004));        // SHA1
        data.AddRange(BitConverter.GetBytes((ushort)20));
        data.AddRange(BitConverter.GetBytes((ushort)0x000B));        // SHA256
        data.AddRange(BitConverter.GetBytes((ushort)32));
        data.Add(0);                                                 // vendorInfoSize

        var ev = new List<byte>();
        ev.AddRange(BitConverter.GetBytes((int)0));                  // pcrIndex
        ev.AddRange(BitConverter.GetBytes((uint)TcgLogParser.EvNoAction));
        ev.AddRange(new byte[20]);                                   // 1.2-style SHA1 digest placeholder
        ev.AddRange(BitConverter.GetBytes((uint)data.Count));        // eventDataSize
        ev.AddRange(data);
        return ev.ToArray();
    }

    /// <summary>Builds a 2.0 event with dual SHA1+SHA256 digests and a UTF-16 device-path payload.</summary>
    private static byte[] Event2(int pcr, uint eventType, byte[] sha256Digest, string devicePath)
    {
        var payload = new List<byte>();
        foreach (var c in devicePath)
        {
            payload.Add((byte)c);
            payload.Add(0);
        }
        payload.Add(0);
        payload.Add(0);

        var ev = new List<byte>();
        ev.AddRange(BitConverter.GetBytes(pcr));
        ev.AddRange(BitConverter.GetBytes(eventType));
        ev.AddRange(BitConverter.GetBytes((uint)2));                 // digest count
        ev.AddRange(BitConverter.GetBytes((ushort)0x0004));          // SHA1
        ev.AddRange(new byte[20]);
        ev.AddRange(BitConverter.GetBytes((ushort)0x000B));          // SHA256
        ev.AddRange(sha256Digest);
        ev.AddRange(BitConverter.GetBytes((uint)payload.Count));     // eventSize
        ev.AddRange(payload);
        return ev.ToArray();
    }

    [Fact]
    public void ExtractsSha256DigestsAndPaths_FromV2Log()
    {
        byte[] digest1 = SHA256.HashData(Encoding.UTF8.GetBytes("bootmgfw-content"));
        byte[] digest2 = SHA256.HashData(Encoding.UTF8.GetBytes("bcd-content"));

        var log = SpecIdEvent()
            .Concat(Event2(4, TcgLogParser.EvEfiBootServicesApplication, digest1, @"\EFI\Microsoft\Boot\bootmgfw.efi"))
            .Concat(Event2(5, TcgLogParser.EvEfiBootServicesApplication, digest2, @"\EFI\Microsoft\Boot\BCD"))
            .ToArray();

        var results = TcgLogParser.ExtractFileDigests(log, new HashSet<int> { 4, 5 });

        Assert.Equal(2, results.Count);
        Assert.Equal("efi\\microsoft\\boot\\bootmgfw.efi", results[0].Path);
        Assert.Equal(Convert.ToHexString(digest1), results[0].Sha256);
        Assert.Equal(4, results[0].PcrIndex);
        Assert.Equal("efi\\microsoft\\boot\\bcd", results[1].Path);
        Assert.Equal(Convert.ToHexString(digest2), results[1].Sha256);
    }

    [Fact]
    public void FiltersPcrs_IgnoresOtherIndices()
    {
        byte[] digest = SHA256.HashData(Encoding.UTF8.GetBytes("something"));
        var log = SpecIdEvent()
            .Concat(Event2(7, TcgLogParser.EvEfiBootServicesApplication, digest, @"\EFI\evil.efi"))
            .ToArray();

        var results = TcgLogParser.ExtractFileDigests(log, new HashSet<int> { 4, 5 });
        Assert.Empty(results);
    }

    [Fact]
    public void TruncatedLog_ReturnsPartialWithoutThrowing()
    {
        byte[] digest = SHA256.HashData(Encoding.UTF8.GetBytes("bootmgfw-content"));
        var first = Event2(4, TcgLogParser.EvEfiBootServicesApplication, digest, @"\EFI\Microsoft\Boot\bootmgfw.efi");
        var truncatedTail = Event2(5, TcgLogParser.EvEfiBootServicesApplication, digest, @"\EFI\Microsoft\Boot\BCD")[..10];

        var log = SpecIdEvent().Concat(first).Concat(truncatedTail).ToArray();
        var results = TcgLogParser.ExtractFileDigests(log, new HashSet<int> { 4, 5 });

        Assert.Single(results);
        Assert.Equal("efi\\microsoft\\boot\\bootmgfw.efi", results[0].Path);
    }

    [Fact]
    public void EmptyLog_ReturnsEmpty()
    {
        Assert.Empty(TcgLogParser.ExtractFileDigests([], new HashSet<int> { 4, 5 }));
        Assert.Empty(TcgLogParser.ExtractFileDigests(new byte[] { 1, 2, 3 }, new HashSet<int> { 4, 5 }));
    }

    [Fact]
    public void ExtractPath_PicksTheLongestPathLikeString()
    {
        // Payload contains junk text plus a device path; the parser must pick the path.
        var data = new List<byte>();
        foreach (var c in "randomtext") { data.Add((byte)c); data.Add(0); }
        data.Add(0); data.Add(0);
        foreach (var c in @"\EFI\Microsoft\Boot\bootmgfw.efi") { data.Add((byte)c); data.Add(0); }
        data.Add(0); data.Add(0);

        var bytes = data.ToArray();
        Assert.Equal(@"\EFI\Microsoft\Boot\bootmgfw.efi", TcgLogParser.ExtractPath(bytes, 0, bytes.Length));
    }
}
