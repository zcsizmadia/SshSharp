using SshSharp.Protocol;
using SshSharp.Tests.Keys;
using SshSharp.Tests.Protocol;

namespace SshSharp.Tests;

/// <summary><see cref="SshClient.ScanServerAsync(Func{CancellationToken, ValueTask{Stream}}, SshHostKeyScanOptions?, CancellationToken)"/> (#554).</summary>
public class ServerScanTests
{
    private static CancellationToken Timeout() => new CancellationTokenSource(TimeSpan.FromSeconds(60)).Token;

    /// <summary>Scans one fake server; the scan must open one stream only.</summary>
    private static async Task<SshServerScan> ScanAsync(FakeServerOptions server, SshHostKeyScanOptions? options = null)
    {
        await using var fake = new FakeSshServer(server);
        var opened = 0;
        var scan = await SshClient.ScanServerAsync(ct =>
        {
            opened++;
            _ = fake.StartAsync(ct);
            return ValueTask.FromResult(fake.ClientStream);
        }, options ?? new SshHostKeyScanOptions { Timeout = TimeSpan.FromSeconds(45) }, Timeout());
        await Assert.That(opened).IsEqualTo(1);
        return scan;
    }

    [Test]
    public async Task TheServersLists_WhatIsNegotiated_AndTheHostKey_AreReported()
    {
        var key = FakeHostKey.Ed25519();
        var scan = await ScanAsync(new FakeServerOptions { HostKey = key, ExtraHostKeys = [FakeHostKey.Ecdsa(256)], Kex = SshAlgorithms.Sntrup761X25519Sha512, Cipher = "aes256-ctr" });

        await Assert.That(scan.ServerIdentification).IsEqualTo("SSH-2.0-FakeServer_1.0");
        await Assert.That(scan.Offered.KeyExchange).Contains("sntrup761x25519-sha512");
        await Assert.That(scan.Offered.HasPostQuantumKeyExchange).IsTrue();
        await Assert.That(scan.Offered.HasStrictKeyExchange).IsTrue();
        await Assert.That(string.Join(",", scan.Offered.HostKeys)).IsEqualTo("ssh-ed25519,ecdsa-sha2-nistp256");
        foreach (var ciphers in new[] { scan.Offered.EncryptionClientToServer, scan.Offered.EncryptionServerToClient })
        {
            await Assert.That(string.Join(",", ciphers)).IsEqualTo("aes256-ctr");
        }

        foreach (var macs in new[] { scan.Offered.MacClientToServer, scan.Offered.MacServerToClient })
        {
            await Assert.That(string.Join(",", macs)).IsEqualTo("hmac-sha2-256-etm@openssh.com");
        }

        foreach (var compression in new[] { scan.Offered.CompressionClientToServer, scan.Offered.CompressionServerToClient })
        {
            await Assert.That(compression).Contains("none");
        }

        await Assert.That(scan.Negotiated!.KeyExchange).IsEqualTo("sntrup761x25519-sha512");
        await Assert.That(scan.Negotiated.IsPostQuantum).IsTrue();
        await Assert.That(scan.Negotiated.HostKeyAlgorithm).IsEqualTo("ssh-ed25519");
        await Assert.That(scan.HostKey!.Fingerprint).IsEqualTo(key.Fingerprint);
    }

    [Test]
    [Arguments("diffie-hellman-group1-sha1", "aes256-gcm@openssh.com")]
    [Arguments("curve25519-sha256", "3des-cbc")]
    public async Task AServerWithNothingInCommon_StillShowsItsLists(string kex, string cipher)
    {
        var scan = await ScanAsync(new FakeServerOptions { Kex = kex, Cipher = cipher, AdvertiseStrictKex = false });

        await Assert.That(scan.Negotiated).IsNull();
        await Assert.That(scan.HostKey).IsNull();
        await Assert.That(scan.Offered.KeyExchange).Contains(kex);
        await Assert.That(scan.Offered.EncryptionClientToServer).Contains(cipher);
        await Assert.That(scan.Offered.HasPostQuantumKeyExchange).IsFalse();
        await Assert.That(scan.Offered.HasStrictKeyExchange).IsFalse();
    }

    [Test]
    public async Task ThePostQuantumAnswer_IsTheServers_NotThisPlatforms()
    {
        // FIPS mode does not negotiate this method, and .NET 8 has no ML-KEM: what the server offers stays the same.
        var scan = await ScanAsync(new FakeServerOptions { Kex = SshAlgorithms.MlKem768X25519Sha256 },
            new SshHostKeyScanOptions { FipsMode = true, Timeout = TimeSpan.FromSeconds(45) });

        await Assert.That(scan.Offered.HasPostQuantumKeyExchange).IsTrue();
        await Assert.That(scan.Negotiated).IsNull();
    }

    [Test]
    public async Task TheOptions_ChooseTheHostKey_AndACertificateComesWithIt()
    {
        using var authority = SshPrivateKey.Parse(TestKeys.OpenSshEd25519(out _));
        var plain = FakeHostKey.Ed25519();
        var ecdsa = FakeHostKey.Ecdsa(256);
        var server = new FakeServerOptions
        {
            HostKey = plain,
            ExtraHostKeys = [ecdsa],
            HostCertificate = FakeHostKey.Certified(plain, TestKeys.Certificate(authority, plain.Blob, SshCertificateType.Host, ["host.example"])),
        };

        var certified = await ScanAsync(server, new SshHostKeyScanOptions { IncludeCertificates = true, Timeout = TimeSpan.FromSeconds(45) });
        await Assert.That(certified.HostKey!.Certificate!.Principals).IsEquivalentTo(["host.example"]);

        var other = await ScanAsync(server, new SshHostKeyScanOptions { HostKeyAlgorithms = ["ecdsa-sha2-nistp256"], Timeout = TimeSpan.FromSeconds(45) });
        await Assert.That(other.HostKey!.Fingerprint).IsEqualTo(ecdsa.Fingerprint);
    }

    [Test]
    public async Task AFailureAfterTheAlgorithmsAreAgreed_IsAnError()
    {
        await Assert.That(async () => await ScanAsync(new FakeServerOptions { CorruptSignature = true })).Throws<SshHostKeyException>();
        await Assert.That(async () => await ScanAsync(new FakeServerOptions { CloseAfterKexInit = true, SilentOnConnect = false })).Throws<SshException>();
    }

    [Test]
    public async Task ASilentServer_TimesOut_AndAnUnreachableOne_IsAConnectFailure()
    {
        var silent = await Assert.That(async () => await ScanAsync(new FakeServerOptions { SilentOnConnect = true },
            new SshHostKeyScanOptions { Timeout = TimeSpan.FromMilliseconds(300) })).Throws<SshException>();
        await Assert.That(silent!.Reason).IsEqualTo(SshFailureReason.Timeout);

        // Port 1 on loopback: nothing listens there.
        var unreachable = await Assert.That(async () => await SshClient.ScanServerAsync("127.0.0.1", 1, cancellationToken: Timeout())).Throws<SshException>();
        await Assert.That(unreachable!.Reason).IsEqualTo(SshFailureReason.ConnectFailed);
    }

    [Test]
    public async Task AHostKeyScan_StillFails_WhenOnlyTheKeyExchangeDoesNotMatch()
    {
        // An empty list of keys would say that the server has none of the types asked for.
        await using var fake = new FakeSshServer(new FakeServerOptions { Kex = "diffie-hellman-group1-sha1" });
        var error = await Assert.That(async () => await SshClient.ScanHostKeysAsync(ct =>
        {
            _ = fake.StartAsync(ct);
            return ValueTask.FromResult(fake.ClientStream);
        }, new SshHostKeyScanOptions { Timeout = TimeSpan.FromSeconds(45) }, Timeout())).Throws<SshException>();
        await Assert.That(error!.Reason).IsEqualTo(SshFailureReason.KeyExchangeFailed);
    }
}
