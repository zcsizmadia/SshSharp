using System.Security.Cryptography;
using System.Text;
using SshSharp.Crypto;
using SshSharp.Keys;
using SshSharp.Protocol;
using SshSharp.Tests.Protocol;

namespace SshSharp.Tests.Keys;

/// <summary>
/// The ML-DSA hybrid keys, ssh-mldsa44-ed25519 and ssh-mldsa87-p384 (draft-ietf-sshm-composite-sigs, #487): the draft's example keys and
/// signatures, keys and signatures made by OpenSSH 10.7, and every place SshSharp uses a key.
/// </summary>
public sealed class MlDsaHybridTests : IDisposable
{
    private const string DraftMessage = "Was I sleeping, while the others suffered?";

    private readonly string _dir = Directory.CreateTempSubdirectory("sshsharp-mldsa-").FullName;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private static CancellationToken Timeout() => new CancellationTokenSource(TimeSpan.FromSeconds(60)).Token;

    private static string Fixture(string name) => Path.Combine(AppContext.BaseDirectory, "Fixtures", "mldsa", name);

    private static byte[] Draft(string scheme, string what) => Convert.FromBase64String(
        File.ReadLines(Fixture("draft-ietf-sshm-composite-sigs-04.txt")).Single(l => l.StartsWith($"{scheme} {what} ", StringComparison.Ordinal)).Split(' ')[2]);

    /// <summary>The draft gives a private key as an agent takes it; the OpenSSH format has the same fields between check values and a comment.</summary>
    private static SshPrivateKey DraftPrivateKey(string scheme) => PrivateKeyParser.ParseOpenSshPrivate(SshPrivateKey.Encode(w =>
    {
        w.WriteUInt32(7);
        w.WriteUInt32(7);
        w.WriteBytes(Draft(scheme, "private"));
        w.WriteString(string.Empty);
    }));

    // ---- the draft's vectors ----

    [Test]
    [Arguments("mldsa44-ed25519", "2eb99bdc32f68032042d5e9865fac1b6a90496ffe7f5f1099c46822fa2287928", 512)]
    [Arguments("mldsa87-p384", "db7feec102ec9bad805f2a068069c5a324ab928e9bca04ce20c4742c9b893cdd", 640)]
    public async Task TheDraftsPublicKeys_AreReadOnEveryPlatform(string scheme, string sshfp, int bits)
    {
        var blob = Draft(scheme, "public");
        await Assert.That(Convert.ToHexString(SHA256.HashData(blob)).ToLowerInvariant()).IsEqualTo(sshfp); // the draft's SSHFP record
        var key = SshPublicKey.Parse($"ssh-{scheme} {Convert.ToBase64String(blob)}");
        await Assert.That(key.KeyType).IsEqualTo("ssh-" + scheme);
        await Assert.That(key.KeySizeBits).IsEqualTo(bits);
    }

    [Test]
    [Arguments("mldsa44-ed25519")]
    [Arguments("mldsa87-p384")]
    public async Task TheDraftsSignatures_Verify_AndEachHalfIsNeeded(string scheme)
    {
        var key = VerifyingKey.Parse(Draft(scheme, "public"));
        var signature = Draft(scheme, "signature");
        var message = Encoding.ASCII.GetBytes(DraftMessage);
        await Assert.That(key.VerifySignature(key.KeyType, signature, message)).IsEqualTo(CompositeMlDsa.IsSupported);
        MlDsaSupport.Require();

        // One bit of either half, or of the message, and it does not verify: neither half stands in for the other.
        var header = 4 + key.KeyType.Length + 4;
        foreach (var at in new[] { header + 10, signature.Length - 1 })
        {
            var changed = signature.ToArray();
            changed[at] ^= 1;
            await Assert.That(key.VerifySignature(key.KeyType, changed, message)).IsFalse();
        }

        message[0] ^= 1;
        await Assert.That(key.VerifySignature(key.KeyType, signature, message)).IsFalse();
        message[0] ^= 1;

        // Nor under another algorithm's name, nor with a half missing or something after it.
        await Assert.That(key.VerifySignature("ssh-ed25519", signature, message)).IsFalse();
        var mlDsa = scheme == "mldsa44-ed25519" ? 2420 : 4627;
        var body = signature[header..];
        foreach (var wrong in new[] { body[..mlDsa], body[mlDsa..], body[..^1], [.. body, 0], [] })
        {
            var blob = SshPrivateKey.Encode(w =>
            {
                w.WriteString(key.KeyType);
                w.WriteString(wrong);
            });
            await Assert.That(key.VerifySignature(key.KeyType, blob, message)).IsFalse();
        }
    }

    [Test]
    [Arguments("mldsa44-ed25519")]
    [Arguments("mldsa87-p384")]
    public async Task TheDraftsPrivateKeys_GiveItsPublicKeys_AndSign(string scheme)
    {
        MlDsaSupport.Require();
        using var key = DraftPrivateKey(scheme);
        await Assert.That(key.PublicKey.Span.SequenceEqual(Draft(scheme, "public"))).IsTrue();

        var message = Encoding.ASCII.GetBytes(DraftMessage);
        await Assert.That(key.GetPublicKey().VerifySignature(message, key.Sign(key.KeyType, message))).IsTrue();
        await Assert.That(() => key.Sign("ssh-ed25519", message)).Throws<ArgumentException>();

        // Written back, the private fields are the draft's, byte for byte.
        var written = SshPrivateKey.Encode(key.WriteAgentIdentity);
        await Assert.That(written.AsSpan().SequenceEqual(Draft(scheme, "private"))).IsTrue();
    }

    [Test]
    public async Task TheMessageRepresentative_IsPrefixLabelEmptyContextAndHash()
    {
        var expected = "CompositeAlgorithmSignatures2025COMPSIG-MLDSA87-ECDSA-P384-SHA512\0"u8.ToArray().Concat(SHA512.HashData("m"u8)).ToArray();
        await Assert.That(CompositeMlDsa.MlDsa87P384.Representative("m"u8).AsSpan().SequenceEqual(expected)).IsTrue();
    }

    // ---- OpenSSH 10.7's files (its regress/unittests testdata) ----

    [Test]
    [Arguments("mldsa44_ed25519_1")]
    [Arguments("mldsa87_p384_1")]
    public async Task OpenSshCertificates_AreRead_AndTheirSignaturesVerify(string file)
    {
        var certificate = SshCertificate.Parse(await File.ReadAllTextAsync(Fixture(file + "-cert.pub")));
        await Assert.That(certificate.GetPublicKey().Fingerprint).IsEqualTo((await File.ReadAllTextAsync(Fixture(file + ".fp"))).Trim());
        await Assert.That(certificate.VerifySignature()).IsTrue(); // the authority's key is a classic one
    }

    [Test]
    [Arguments("mldsa44-ed25519")]
    [Arguments("mldsa87-p384")]
    public async Task OpenSshFileSignatures_Verify(string file)
    {
        MlDsaSupport.Require();
        var signature = SshSignature.Parse(await File.ReadAllTextAsync(Fixture(file + ".sig")));
        var signers = SshAllowedSigners.Parse("dev@example.com " + await File.ReadAllTextAsync(Fixture(file + ".pub")));
        await Assert.That(signers.Verify(signature, "dev@example.com", "This is a test, this is only a test"u8, "unittest")).IsTrue();
        await Assert.That(signers.Verify(signature, "dev@example.com", "This is another test"u8, "unittest")).IsFalse();
        await Assert.That(signers.Verify(signature, "dev@example.com", "This is a test, this is only a test"u8, "git")).IsFalse();
    }

    // ---- malformed keys ----

    [Test]
    public async Task MalformedPublicKeys_AreRefused()
    {
        foreach (var scheme in new[] { "mldsa44-ed25519", "mldsa87-p384" })
        {
            var reader = new SshReader(Draft(scheme, "public"));
            var type = reader.ReadUtf8String();
            var composite = reader.ReadString().ToArray();
            var offCurve = composite.ToArray();
            offCurve[^1] ^= 1; // P-384: no longer on the curve. (Any 32 bytes may be an Ed25519 key until it is used.)
            byte[][] malformed = scheme == "mldsa87-p384"
                ? [[], composite[..100], composite[..2592], composite[..^1], [.. composite, 0], offCurve]
                : [[], composite[..100], composite[..1312], composite[..^1], [.. composite, 0]];
            foreach (var wrong in malformed)
            {
                var blob = SshPrivateKey.Encode(w =>
                {
                    w.WriteString(type);
                    w.WriteString(wrong);
                });
                await Assert.That(() => VerifyingKey.Parse(blob)).Throws<SshProtocolException>();
                await Assert.That(SshPublicKey.TryParse($"{type} {Convert.ToBase64String(blob)}", out _)).IsFalse();
            }
        }
    }

    [Test]
    [Arguments(SshKeyType.MlDsa44Ed25519)]
    [Arguments(SshKeyType.MlDsa87P384)]
    public async Task APrivateKeyFile_WhosePublicKeyIsAnother_IsRefused(SshKeyType type)
    {
        MlDsaSupport.Require();
        using var one = SshPrivateKey.Generate(type);
        using var two = SshPrivateKey.Generate(type);
        var (publicOne, secretOne) = Fields(one);
        var (publicTwo, secretTwo) = Fields(two);

        // Another key's public half, one half of the secret from another key, and secrets of the wrong length.
        (byte[] Public, byte[] Secret)[] cases =
        [
            (publicTwo, secretOne),
            (publicOne, [.. secretTwo[..32], .. secretOne[32..]]),
            (publicOne, [.. secretOne[..32], .. secretTwo[32..]]),
            (publicOne, secretOne[..31]),
            (publicOne, secretOne[..32]),
            (publicOne, [.. secretOne, 0]),
            (publicOne[..100], secretOne),
        ];
        foreach (var (publicKey, secret) in cases)
        {
            var section = SshPrivateKey.Encode(w =>
            {
                w.WriteUInt32(7);
                w.WriteUInt32(7);
                w.WriteString(one.KeyType);
                w.WriteString(publicKey);
                w.WriteString(secret);
                w.WriteString(string.Empty);
            });
            var file = SshPrivateKey.Encode(w =>
            {
                w.WriteBytes("openssh-key-v1\0"u8);
                w.WriteString("none");
                w.WriteString("none");
                w.WriteString(string.Empty);
                w.WriteUInt32(1);
                w.WriteString(one.PublicKey.Span);
                w.WriteString(section);
            });
            var text = Encoding.ASCII.GetString(OpenSshKeyWriter.Armor("OPENSSH PRIVATE KEY", file, 70));
            await Assert.That(() => SshPrivateKey.Parse(text)).Throws<FormatException>();
        }
    }

    [Test]
    [Arguments("sk-ssh-ed25519@openssh.com", false)]
    [Arguments("sk-ecdsa-sha2-nistp256@openssh.com", false)]
    [Arguments("sk-ecdsa-sha2-nistp384@openssh.com", false)]
    [Arguments("ssh-mldsa44-ed25519", true)]
    [Arguments("ssh-mldsa87-p384", true)]
    public async Task AnEncryptedFile_OfATypeThatCannotBeUsed_IsRefusedBeforeThePassphraseIsAskedFor(string type, bool usableWithMlDsa)
    {
        var file = SshPrivateKey.Encode(w =>
        {
            w.WriteBytes("openssh-key-v1\0"u8);
            w.WriteString("aes256-ctr");
            w.WriteString("bcrypt");
            w.WriteString(SshPrivateKey.Encode(o =>
            {
                o.WriteString(new byte[16]);
                o.WriteUInt32(1);
            }));
            w.WriteUInt32(1);
            w.WriteString(SshPrivateKey.Encode(p => p.WriteString(type)));
            w.WriteString(new byte[64]);
        });
        var text = Encoding.ASCII.GetString(OpenSshKeyWriter.Armor("OPENSSH PRIVATE KEY", file, 70));
        var asked = usableWithMlDsa && CompositeMlDsa.IsSupported;
        var error = await Assert.That(() => SshPrivateKey.Parse(text)).Throws<FormatException>();
        await Assert.That(error!.Message.Contains("passphrase is required", StringComparison.Ordinal)).IsEqualTo(asked);
    }

    private static (byte[] Public, byte[] Secret) Fields(SshPrivateKey key)
    {
        var fields = SshPrivateKey.Encode(key.WritePrivateFields);
        var reader = new SshReader(fields);
        return (reader.ReadString().ToArray(), reader.ReadString().ToArray());
    }

    // ---- using the keys ----

    [Test]
    [Arguments(SshKeyType.MlDsa44Ed25519)]
    [Arguments(SshKeyType.MlDsa87P384)]
    public async Task AGeneratedKey_IsSavedAndLoaded_InTheOpenSshFormatOnly(SshKeyType type)
    {
        MlDsaSupport.Require();
        using var key = SshPrivateKey.Generate(type, "tester@example.com");
        var passphrase = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
        using var plain = SshPrivateKey.Parse(key.ToOpenSshPrivateKey());
        using var encrypted = SshPrivateKey.Parse(key.ToOpenSshPrivateKey(passphrase, 1), passphrase);
        foreach (var read in new[] { plain, encrypted })
        {
            await Assert.That(read.Fingerprint).IsEqualTo(key.Fingerprint);
            await Assert.That(read.Comment).IsEqualTo("tester@example.com");
            await Assert.That(key.GetPublicKey().VerifySignature("data"u8, read.Sign(read.KeyType, "data"u8))).IsTrue();
        }

        await Assert.That(() => key.ToPkcs8PrivateKey()).Throws<NotSupportedException>().WithMessageContaining("OpenSSH format");
        await Assert.That(() => key.ToPuttyPrivateKey()).Throws<NotSupportedException>().WithMessageContaining("OpenSSH format");

        key.Dispose();
        await Assert.That(() => key.Sign(key.KeyType, "data"u8)).Throws<ObjectDisposedException>();
    }

    [Test]
    [Arguments(SshKeyType.MlDsa44Ed25519, false)]
    [Arguments(SshKeyType.MlDsa87P384, false)]
    [Arguments(SshKeyType.MlDsa44Ed25519, true)]
    [Arguments(SshKeyType.MlDsa87P384, true)]
    public async Task AUserKey_LogsIn_AlsoWithACertificate_AndFromASigner(SshKeyType type, bool certified)
    {
        MlDsaSupport.Require();
        using var local = SshPrivateKey.Generate(type);
        using var signed = SshPrivateKey.FromSigner(new ExternalKeyTests.TestSigner(local));
        foreach (var plain in new[] { local, signed })
        {
            var key = plain;
            if (certified)
            {
                using var authority = SshPrivateKey.Generate(type);
                var certificate = await new SshCertificateBuilder(local.GetPublicKey(), SshCertificateType.User, "test")
                {
                    Principals = { "tester" },
                    ValidBefore = DateTimeOffset.UtcNow.AddHours(1),
                }.SignAsync(authority, Timeout());
                await Assert.That(certificate.Algorithm).IsEqualTo(local.KeyType + "-cert");
                await Assert.That(certificate.IsValidFor(authority.GetPublicKey(), SshCertificateType.User, "tester", DateTimeOffset.UtcNow, out _)).IsTrue();
                key = plain.WithCertificate(certificate);
            }

            await using var server = new FakeSessionServer(new FakeServerOptions { ServerSigAlgs = key.SignatureAlgorithms[0] + "," + local.KeyType })
            {
                AdvertisedMethods = ["publickey"],
                AuthorizedKeys = [key.PublicKey.ToArray()],
            };
            _ = server.StartAsync();
            await using var client = await SshClient.ConnectAsync(server.ClientStream, new SshClientOptions
            {
                UserName = "tester",
                PrivateKeys = [key],
                HostKeyVerifier = SshHostKeyVerifier.FromDelegate((_, _) => ValueTask.FromResult(true)),
            }, leaveOpen: true, Timeout());
            await Assert.That(client.IsConnected).IsTrue();
        }
    }

    [Test]
    [Arguments(SshKeyType.MlDsa44Ed25519)]
    [Arguments(SshKeyType.MlDsa87P384)]
    public async Task AHostKey_IsChecked_AndAskedForWhenItIsTheKnownOne(SshKeyType type)
    {
        MlDsaSupport.Require();
        using var hostKey = SshPrivateKey.Generate(type);
        var options = new FakeServerOptions { HostKey = FakeHostKey.Ed25519(), ExtraHostKeys = [FakeHostKey.From(hostKey)] };

        // Not known: the server's Ed25519 key, as before 1.5. Known by the hybrid key: that one.
        await using (var server = new FakeSessionServer(options))
        await using (var client = await ConnectAsync(server, SshHostKeyVerifier.FromDelegate((_, _) => ValueTask.FromResult(true))))
        {
            await Assert.That(client.HostKey.KeyType).IsEqualTo("ssh-ed25519");
        }

        var knownHosts = Path.Combine(_dir, "known_hosts");
        await File.WriteAllTextAsync(knownHosts, $"target.example.com {hostKey.KeyType} {Convert.ToBase64String(hostKey.PublicKey.Span)}\n");
        await using (var server = new FakeSessionServer(options))
        await using (var client = await ConnectAsync(server, new KnownHostsVerifier([knownHosts])))
        {
            await Assert.That(client.HostKey.Fingerprint).IsEqualTo(hostKey.Fingerprint);
        }

        // A signature that does not verify ends the connection.
        await using var corrupt = new FakeSessionServer(new FakeServerOptions { HostKey = FakeHostKey.From(hostKey), CorruptSignature = true });
        await Assert.That(async () => await ConnectAsync(corrupt, new KnownHostsVerifier([knownHosts]))).Throws<SshException>();
    }

    [Test]
    public async Task AHostCertificate_FromAHybridAuthority_IsTrusted_UnlessCASignatureAlgorithmsLeavesItOut()
    {
        MlDsaSupport.Require();
        using var authority = SshPrivateKey.Generate(SshKeyType.MlDsa87P384);
        using var hostKey = SshPrivateKey.Generate(SshKeyType.MlDsa44Ed25519);
        var certificate = await new SshCertificateBuilder(hostKey.GetPublicKey(), SshCertificateType.Host, "host")
        {
            Principals = { "target.example.com" },
            ValidBefore = DateTimeOffset.UtcNow.AddHours(1),
        }.SignAsync(authority, Timeout());
        var knownHosts = Path.Combine(_dir, "known_hosts");
        await File.WriteAllTextAsync(knownHosts, $"@cert-authority *.example.com {authority.GetPublicKey().ToAuthorizedKeysLine()}\n");
        var plain = FakeHostKey.From(hostKey);
        var options = new FakeServerOptions { HostKey = plain, HostCertificate = FakeHostKey.Certified(plain, certificate.Blob.ToArray()) };

        await using (var server = new FakeSessionServer(options))
        await using (var client = await ConnectAsync(server, new KnownHostsVerifier([knownHosts])))
        {
            await Assert.That(client.HostKey.Certificate!.KeyId).IsEqualTo("host");
        }

        await using var refused = new FakeSessionServer(options);
        await Assert.That(async () => await ConnectAsync(refused, new KnownHostsVerifier([knownHosts]), SshAlgorithmList.Only("ssh-ed25519")))
            .Throws<SshException>();
    }

    private static async Task<SshClient> ConnectAsync(FakeSessionServer server, SshHostKeyVerifier verifier, SshAlgorithmList? caSignatureAlgorithms = null)
    {
        _ = server.StartAsync();
        return await SshClient.ConnectAsync(server.ClientStream, new SshClientOptions
        {
            UserName = "tester",
            Password = TestSecrets.Password,
            HostKeyAlias = "target.example.com",
            HostKeyVerifier = verifier,
            CASignatureAlgorithms = caSignatureAlgorithms,
        }, leaveOpen: true, Timeout());
    }

    // ---- the lists, and platforms without ML-DSA ----

    [Test]
    public async Task TheHybrids_AreOfferedLast_WhereThePlatformHasMlDsa_AndFipsModeKeepsTheP384One()
    {
        await Assert.That(string.Join(",", new AlgorithmPreferences().HostKeys.Skip(6))).IsEqualTo(string.Join(",", MlDsaSupport.OfferedNames));
        await Assert.That(AlgorithmPreferences.Fips().HostKeys.Contains("ssh-mldsa87-p384")).IsEqualTo(CompositeMlDsa.IsSupported);
        await Assert.That(AlgorithmPreferences.Fips().HostKeys.Contains("ssh-mldsa44-ed25519")).IsFalse();

        // The names are valid everywhere, as the ML-KEM ones are; where the platform cannot check them they are dropped.
        var options = new SshClientOptions
        {
            UserName = "u",
            HostKeyVerifier = SshHostKeyVerifier.FromDelegate((_, _) => ValueTask.FromResult(true)),
            HostKeyAlgorithms = SshAlgorithmList.Only("ssh-mldsa44-ed25519", "ssh-ed25519"),
        };
        await Assert.That(string.Join(",", AlgorithmPreferences.FromOptions(options).HostKeys))
            .IsEqualTo(CompositeMlDsa.IsSupported ? "ssh-mldsa44-ed25519,ssh-ed25519" : "ssh-ed25519");
    }

    [Test]
    public async Task WithoutMlDsa_WhatNeedsItSaysSo()
    {
        if (CompositeMlDsa.IsSupported)
        {
            using var generated = SshPrivateKey.Generate(SshKeyType.MlDsa44Ed25519);
            await Assert.That(generated.KeyType).IsEqualTo("ssh-mldsa44-ed25519");
            return;
        }

        await Assert.That(() => SshPrivateKey.Generate(SshKeyType.MlDsa44Ed25519)).Throws<PlatformNotSupportedException>().WithMessageContaining("ML-DSA");
        await Assert.That(() => DraftPrivateKey("mldsa87-p384")).Throws<FormatException>().WithMessageContaining("ML-DSA");
        var key = SshPublicKey.Parse(await File.ReadAllTextAsync(Fixture("mldsa44-ed25519.pub")));
        await Assert.That(() => key.VerifySignature("data"u8, "signature"u8)).Throws<PlatformNotSupportedException>();
        await Assert.That(() => SshPrivateKey.FromSigner(new NoSigner(key.Blob))).Throws<PlatformNotSupportedException>();

        // A certificate for a hybrid key from a classic authority can still be checked: that signature is the authority's.
        await Assert.That(SshCertificate.Parse(await File.ReadAllTextAsync(Fixture("mldsa44_ed25519_1-cert.pub"))).VerifySignature()).IsTrue();
    }

    private sealed class NoSigner(ReadOnlyMemory<byte> publicKey) : SshKeySigner(publicKey)
    {
        public override ValueTask<byte[]> SignAsync(SshSignRequest request, CancellationToken cancellationToken) => throw new NotSupportedException();
    }
}
