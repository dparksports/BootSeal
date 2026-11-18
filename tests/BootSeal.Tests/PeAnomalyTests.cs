using BootSeal.Core;
using Xunit;

namespace BootSeal.Tests;

public class PeAnomalyTests
{
    [Fact]
    public void NormalExecutableImage_IsClean()
    {
        var inspection = PeAnomaly.Inspect(TestPeBuilder.Build());
        Assert.True(inspection.IsPe);
        Assert.False(inspection.HasSecurityDirectory);
        Assert.False(inspection.AnyWritableExecutableSection);
    }

    [Fact]
    public void WritableExecutableSection_IsFlagged()
    {
        var inspection = PeAnomaly.Inspect(TestPeBuilder.Build(sectionCharacteristics: TestPeBuilder.CharacteristicsReadWriteExecute));
        Assert.True(inspection.IsPe);
        Assert.True(inspection.AnyWritableExecutableSection);
    }

    [Fact]
    public void CertificateDirectory_IsDetected()
    {
        var withCert = PeAnomaly.Inspect(TestPeBuilder.Build(withCertificateDirectory: true, overlay: new byte[] { 1, 2, 3 }));
        Assert.True(withCert.HasSecurityDirectory);

        var withoutCert = PeAnomaly.Inspect(TestPeBuilder.Build());
        Assert.False(withoutCert.HasSecurityDirectory);
    }

    [Fact]
    public void NonPe_ReturnsNotPe()
    {
        Assert.False(PeAnomaly.Inspect(new byte[] { 0x4D, 0x5A, 0x00, 0x00 }).IsPe);
        Assert.False(PeAnomaly.Inspect("garbage"u8.ToArray()).IsPe);
        Assert.False(PeAnomaly.Inspect(Array.Empty<byte>()).IsPe);
    }

    [Fact]
    public void RealWorldBootmgrStructure_ParsesWithoutThrow()
    {
        // The PE hash test suite builds the same layout; inspection must agree on section count.
        var inspection = PeAnomaly.Inspect(TestPeBuilder.Build(section: new byte[0x300]));
        Assert.Equal(1, inspection.NumberOfSections);
    }
}
