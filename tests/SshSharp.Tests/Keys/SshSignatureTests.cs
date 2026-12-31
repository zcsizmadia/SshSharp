using System.Buffers;
using System.Diagnostics;
using System.Text;
using SshSharp.Protocol;

namespace SshSharp.Tests.Keys;

/// <summary>SSHSIG signatures (<c>ssh-keygen -Y sign/verify</c>) and allowed-signers files.</summary>
public class SshSignatureTests
{
    private static readonly byte[] Message = "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor A U Thor\n\nsigned commit\n"u8.ToArray();

    public static IEnumerable<Func<(SshKeyType Type, int Bits)>> Types()
    {
        yield return () => (SshKeyType.Ed25519, 0);
        yield return () => (SshKeyType.EcdsaNistp256, 0);
        yield return () => (SshKeyType.EcdsaNistp384, 0);
        yield return () => (SshKeyType.EcdsaNistp521, 0);
        yield return () => (SshKeyType.Rsa, 2048);
    }

    private static SshPrivateKey Generate(SshKeyType type, int bits) => SshPrivateKey.Generate(type, "signer@example", bits == 0 ? 3072 : bits);

    [Test]
    [MethodDataSource(nameof(Types))]
    public async Task ASignature_RoundTripsThroughItsText_AndVerifies(SshKeyType type, int bits)
    {
        using var key = Generate(type, bits);
        var signature = await SshSignature.SignAsync(key, Message, "git");

        var parsed = SshSignature.Parse(signature.ToString());
        await Assert.That(parsed.Namespace).IsEqualTo("git");
        await Assert.That(parsed.HashAlgorithm).IsEqualTo("sha512");
        await Assert.That(parsed.KeyType).IsEqualTo(key.KeyType);
        await Assert.That(parsed.Fingerprint).IsEqualTo(key.Fingerprint);
        await Assert.That(parsed.PublicKey.ToArray().SequenceEqual(key.PublicKey.ToArray())).IsTrue();
        await Assert.That(parsed.Certificate).IsNull();
        await Assert.That(parsed.Verify(Message, "git")).IsTrue();
        await Assert.That(await parsed.VerifyAsync(new MemoryStream(Message), "git")).IsTrue();

        // Another namespace, or one changed byte, and it no longer verifies.
        await Assert.That(parsed.Verify(Message, "file")).IsFalse();
        var tampered = (byte[])Message.Clone();
        tampered[^2] ^= 1;
        await Assert.That(parsed.Verify(tampered, "git")).IsFalse();
    }

    [Test]
    public async Task Sha256_AndStreams_AreSupported()
    {
        using var key = Generate(SshKeyType.Ed25519, 0);
        var signature = await SshSignature.SignAsync(key, new MemoryStream(Message), "file", "sha256");

        await Assert.That(signature.HashAlgorithm).IsEqualTo("sha256");
        await Assert.That(SshSignature.Parse(signature.ToString()).Verify(Message, "file")).IsTrue();
        await Assert.That(async () => await SshSignature.SignAsync(key, Message, "file", "sha1")).Throws<ArgumentException>();
        await Assert.That(async () => await SshSignature.SignAsync(key, Message, "")).Throws<ArgumentException>();
    }

    [Test]
    public async Task TheText_IsArmoredAsSshKeygenWritesIt()
    {
        using var key = Generate(SshKeyType.Rsa, 2048);
        var text = (await SshSignature.SignAsync(key, Message, "git")).ToString();
        var lines = text.Split('\n');

        await Assert.That(lines[0]).IsEqualTo("-----BEGIN SSH SIGNATURE-----");
        await Assert.That(lines[^2]).IsEqualTo("-----END SSH SIGNATURE-----");
        await Assert.That(lines[^1]).IsEmpty();
        await Assert.That(lines[1..^2].All(l => l.Length is > 0 and <= 70)).IsTrue();
        await Assert.That(lines[1..^3].All(l => l.Length == 70)).IsTrue();
        await Assert.That(Convert.FromBase64String(string.Concat(lines[1..^2])).AsSpan(0, 6).SequenceEqual("SSHSIG"u8)).IsTrue();

        // Parse tolerates CRLF line ends and surrounding text.
        await Assert.That(SshSignature.Parse("junk\r\n" + text.Replace("\n", "\r\n", StringComparison.Ordinal)).Verify(Message, "git")).IsTrue();
    }

    [Test]
    [MethodDataSource(nameof(Types))]
    public async Task Verify_WithTheExpectedKey_AcceptsOnlyThatKeysSignature(SshKeyType type, int bits)
    {
        using var key = Generate(type, bits);
        using var other = Generate(type, bits);
        var signature = SshSignature.Parse((await SshSignature.SignAsync(key, Message, "file")).ToString());
        var expected = SshPublicKey.Parse(key.GetPublicKey().ToAuthorizedKeysLine() + " a comment is ignored");

        await Assert.That(signature.Verify(Message, "file", expected)).IsTrue();
        await Assert.That(await signature.VerifyAsync(new MemoryStream(Message), "file", expected)).IsTrue();
        await Assert.That(signature.Verify(Message, "file", other.GetPublicKey())).IsFalse();
        await Assert.That(await signature.VerifyAsync(new MemoryStream(Message), "file", other.GetPublicKey())).IsFalse();

        // The key alone does not make it valid: the namespace and the message must still match.
        await Assert.That(signature.Verify(Message, "git", expected)).IsFalse();
        await Assert.That(signature.Verify(Message.AsSpan(1), "file", expected)).IsFalse();
        await Assert.That(await signature.VerifyAsync(new MemoryStream(Message, 1, Message.Length - 1), "file", expected)).IsFalse();

        await Assert.That(() => signature.Verify(Message, "file", null!)).Throws<ArgumentNullException>();
        await Assert.That(() => signature.Verify(Message, null!, expected)).Throws<ArgumentNullException>();
        await Assert.That(async () => await signature.VerifyAsync(null!, "file", expected)).Throws<ArgumentNullException>();
        await Assert.That(async () => await signature.VerifyAsync(new MemoryStream(Message), null!, expected)).Throws<ArgumentNullException>();
        await Assert.That(async () => await signature.VerifyAsync(new MemoryStream(Message), "file", null!)).Throws<ArgumentNullException>();
    }

    [Test]
    public async Task Verify_WithTheExpectedKey_AcceptsSshKeygensSignatures()
    {
        // Signatures ssh-keygen -Y sign made over Fixtures/hostkey_message.txt in the namespace "sshsharp" (Fixtures/hostkeys_openssh.txt).
        var lines = File.ReadAllLines(Path.Combine(AppContext.BaseDirectory, "Fixtures", "hostkeys_openssh.txt"));
        var message = File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "Fixtures", "hostkey_message.txt"));
        (SshPublicKey Key, SshSignature Signature) Load(string name)
        {
            var start = Array.IndexOf(lines, $"[{name}]");
            var end = Array.IndexOf(lines, ">>", start);
            return (SshPublicKey.Parse(lines[start + 1]["pub=".Length..]), SshSignature.Parse(string.Join('\n', lines[(start + 4)..end])));
        }

        var (ed25519, ed25519Signature) = Load("ed25519");
        var (rsa, rsaSignature) = Load("rsa");
        await Assert.That(ed25519Signature.Verify(message, "sshsharp", ed25519)).IsTrue();
        await Assert.That(rsaSignature.Verify(message, "sshsharp", rsa)).IsTrue();
        await Assert.That(ed25519Signature.Verify(message, "sshsharp", rsa)).IsFalse();
        await Assert.That(rsaSignature.Verify(message, "sshsharp", ed25519)).IsFalse();
    }

    [Test]
    public async Task Verify_WithTheExpectedKey_TakesACertificateSignatureAsItsCertifiedKeys()
    {
        using var key = Generate(SshKeyType.Ed25519, 0);
        using var authority = Generate(SshKeyType.Ed25519, 0);
        var blob = TestKeys.Certificate(authority, key.PublicKey.ToArray(), SshCertificateType.User, ["dev@example.com"]);
        using var certified = key.WithCertificate(SshCertificate.Parse(TestKeys.CertificateLine(blob)));
        var signature = SshSignature.Parse((await SshSignature.SignAsync(certified, Message, "git")).ToString());

        await Assert.That(signature.Certificate).IsNotNull();
        await Assert.That(signature.Verify(Message, "git", key.GetPublicKey())).IsTrue();
        await Assert.That(await signature.VerifyAsync(new MemoryStream(Message), "git", key.GetPublicKey())).IsTrue();

        // The authority signed the certificate, not the message.
        await Assert.That(signature.Verify(Message, "git", authority.GetPublicKey())).IsFalse();
    }

    [Test]
    public async Task MalformedSignatures_AreRejected()
    {
        using var key = Generate(SshKeyType.Ed25519, 0);
        var good = (await SshSignature.SignAsync(key, Message, "git")).ToString();
        var blob = Convert.FromBase64String(string.Concat(good.Split('\n')[1..^2]));

        static string Armor(byte[] bytes) => $"-----BEGIN SSH SIGNATURE-----\n{Convert.ToBase64String(bytes)}\n-----END SSH SIGNATURE-----\n";

        await Assert.That(() => SshSignature.Parse("not a signature")).Throws<FormatException>();
        await Assert.That(() => SshSignature.Parse("-----BEGIN SSH SIGNATURE-----\n!!!\n-----END SSH SIGNATURE-----")).Throws<FormatException>();
        var badMagic = (byte[])blob.Clone();
        badMagic[0] = (byte)'X';
        await Assert.That(() => SshSignature.Parse(Armor(badMagic))).Throws<FormatException>();
        var badVersion = (byte[])blob.Clone();
        badVersion[9] = 2;
        await Assert.That(() => SshSignature.Parse(Armor(badVersion))).Throws<FormatException>().WithMessageContaining("version 2");
        await Assert.That(() => SshSignature.Parse(Armor([.. blob, 0]))).Throws<FormatException>();
        await Assert.That(() => SshSignature.Parse(Armor(blob[..^3]))).Throws<FormatException>();
    }

    [Test]
    public async Task ASignatureThatCannotBeChecked_DoesNotVerify()
    {
        using var key = Generate(SshKeyType.Ed25519, 0);

        static string Armored(byte[] publicKey, byte[] signature)
        {
            var buffer = new ArrayBufferWriter<byte>();
            var w = new SshWriter(buffer);
            w.WriteBytes("SSHSIG"u8);
            w.WriteUInt32(1);
            w.WriteString(publicKey);
            w.WriteString("git");
            w.WriteString(string.Empty);
            w.WriteString("sha512");
            w.WriteString(signature);
            return $"-----BEGIN SSH SIGNATURE-----\n{Convert.ToBase64String(buffer.WrittenSpan)}\n-----END SSH SIGNATURE-----\n";
        }

        var unknownKeyBuffer = new ArrayBufferWriter<byte>();
        new SshWriter(unknownKeyBuffer).WriteString("unknown-key@example.com");

        // A key type SshSharp cannot verify with, and a signature field too short to name its algorithm.
        await Assert.That(SshSignature.Parse(Armored(unknownKeyBuffer.WrittenSpan.ToArray(), [0, 0, 0, 1, 0x41])).Verify(Message, "git")).IsFalse();
        await Assert.That(SshSignature.Parse(Armored(key.PublicKey.ToArray(), [0, 0])).Verify(Message, "git")).IsFalse();
    }

    [Test]
    public async Task TheText_HasNoEmptyLine_WhenTheBase64FillsItsLastLine()
    {
        // The namespace's length moves the base64's; somewhere in this range it is a whole number of 70-character lines.
        using var key = Generate(SshKeyType.Ed25519, 0);
        var filled = 0;
        for (var length = 1; length <= 140; length++)
        {
            var text = (await SshSignature.SignAsync(key, Message, new string('n', length))).ToString();
            var base64 = text.Split('\n')[1..^2];
            filled += string.Concat(base64).Length % 70 == 0 ? 1 : 0;
            await Assert.That(text).DoesNotContain("\n\n");
        }

        await Assert.That(filled).IsGreaterThan(0);
    }

    [Test]
    public async Task ASignatureByAnotherKey_DoesNotVerifyAsThisKey()
    {
        using var signer = Generate(SshKeyType.Ed25519, 0);
        using var other = Generate(SshKeyType.Ed25519, 0);
        var signature = await SshSignature.SignAsync(signer, Message, "git");

        // Swap the claimed public key for another one: the signature no longer matches it.
        var blob = Convert.FromBase64String(string.Concat(signature.ToString().Split('\n')[1..^2]));
        var swapped = blob.AsSpan().ToArray();
        var publicKey = signer.PublicKey.ToArray();
        var at = swapped.AsSpan().IndexOf(publicKey);
        other.PublicKey.Span.CopyTo(swapped.AsSpan(at));
        var forged = SshSignature.Parse($"-----BEGIN SSH SIGNATURE-----\n{Convert.ToBase64String(swapped)}\n-----END SSH SIGNATURE-----\n");

        await Assert.That(forged.Fingerprint).IsEqualTo(other.Fingerprint);
        await Assert.That(forged.Verify(Message, "git")).IsFalse();
    }

    [Test]
    public async Task AllowedSigners_MatchPrincipalsAndNamespaces()
    {
        using var alice = Generate(SshKeyType.Ed25519, 0);
        using var bob = Generate(SshKeyType.EcdsaNistp256, 0);
        var signers = SshAllowedSigners.Parse($"""
            # team signing keys
            alice@example.com,*@admins.example.com {KeyText(alice)}

            "bob@example.com" namespaces="git,backup-*" {KeyText(bob)} bob's laptop
            """);
        var byAlice = await SshSignature.SignAsync(alice, Message, "git");
        var byBob = await SshSignature.SignAsync(bob, Message, "backup-nightly");

        await Assert.That(signers.Count).IsEqualTo(2);
        await Assert.That(signers.Verify(byAlice, "alice@example.com", Message, "git")).IsTrue();
        await Assert.That(signers.Verify(byAlice, "root@admins.example.com", Message, "git")).IsTrue();
        await Assert.That(await signers.VerifyAsync(byAlice, "alice@example.com", new MemoryStream(Message), "git")).IsTrue();

        // Principals are case-sensitive, and a key signs only as its own principals.
        await Assert.That(signers.Verify(byAlice, "Alice@example.com", Message, "git")).IsFalse();
        await Assert.That(signers.Verify(byAlice, "bob@example.com", Message, "git")).IsFalse();

        // namespaces= limits what bob's key may sign; the signature's own namespace must match too.
        await Assert.That(signers.Verify(byBob, "bob@example.com", Message, "backup-nightly")).IsTrue();
        await Assert.That(signers.Verify(byBob, "bob@example.com", Message, "git")).IsFalse();
        var bobFile = await SshSignature.SignAsync(bob, Message, "file");
        await Assert.That(bobFile.Verify(Message, "file")).IsTrue();
        await Assert.That(signers.Verify(bobFile, "bob@example.com", Message, "file")).IsFalse();

        await Assert.That(signers.FindPrincipals(byAlice)).IsEquivalentTo(["alice@example.com", "*@admins.example.com"]);
        await Assert.That(signers.FindPrincipals(byBob)).IsEquivalentTo(["bob@example.com"]);
    }

    [Test]
    public async Task AllowedSigners_NegatedPrincipals_AndTimes()
    {
        using var key = Generate(SshKeyType.Ed25519, 0);
        var signers = SshAllowedSigners.Parse(
            $"*@example.com,!intern@example.com valid-after=\"20260101\",valid-before=\"20261231235959Z\" {KeyText(key)}");
        var signature = await SshSignature.SignAsync(key, Message, "git");
        var inside = new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero);

        await Assert.That(signers.Verify(signature, "dev@example.com", Message, "git", inside)).IsTrue();
        await Assert.That(signers.Verify(signature, "intern@example.com", Message, "git", inside)).IsFalse();
        await Assert.That(signers.Verify(signature, "dev@example.com", Message, "git", new DateTimeOffset(2025, 6, 1, 0, 0, 0, TimeSpan.Zero))).IsFalse();
        await Assert.That(signers.Verify(signature, "dev@example.com", Message, "git", new DateTimeOffset(2027, 1, 1, 0, 0, 0, TimeSpan.Zero))).IsFalse();
        await Assert.That(signers.FindPrincipals(signature, new DateTimeOffset(2027, 1, 1, 0, 0, 0, TimeSpan.Zero))).IsEmpty();

        // Over a stream, the same times apply.
        await Assert.That(await signers.VerifyAsync(signature, "dev@example.com", new MemoryStream(Message), "git", inside)).IsTrue();
        await Assert.That(await signers.VerifyAsync(signature, "dev@example.com", new MemoryStream(Message), "git", new DateTimeOffset(2027, 1, 1, 0, 0, 0, TimeSpan.Zero)))
            .IsFalse();
    }

    [Test]
    public async Task AllowedSigners_TimesWithHoursAndMinutes_AndInvalidDates()
    {
        using var key = Generate(SshKeyType.Ed25519, 0);
        var signature = await SshSignature.SignAsync(key, Message, "git");
        var signers = SshAllowedSigners.Parse($"dev@example.com valid-before=\"202606011230Z\" {KeyText(key)}");
        await Assert.That(signers.Verify(signature, "dev@example.com", Message, "git", new DateTimeOffset(2026, 6, 1, 12, 30, 0, TimeSpan.Zero))).IsTrue();
        await Assert.That(signers.Verify(signature, "dev@example.com", Message, "git", new DateTimeOffset(2026, 6, 1, 12, 30, 1, TimeSpan.Zero))).IsFalse();

        await Assert.That(() => SshAllowedSigners.Parse($"dev@example.com valid-after=\"20261332\" {KeyText(key)}"))
            .ThrowsExactly<FormatException>().WithMessageContaining("is not a valid date");
        await Assert.That(() => SshAllowedSigners.Parse($"dev@example.com valid-after=\"2026010\" {KeyText(key)}"))
            .ThrowsExactly<FormatException>().WithMessageContaining("is not YYYYMMDD[HHMM[SS]][Z]");
    }

    [Test]
    public async Task AllowedSigners_Namespaces_AreCaseSensitive()
    {
        using var key = Generate(SshKeyType.Ed25519, 0);
        var signature = await SshSignature.SignAsync(key, Message, "GIT");
        var signers = SshAllowedSigners.Parse($"dev@example.com namespaces=\"git\" {KeyText(key)}");
        await Assert.That(signature.Verify(Message, "GIT")).IsTrue();
        await Assert.That(signers.Verify(signature, "dev@example.com", Message, "GIT")).IsFalse();
    }

    [Test]
    public async Task AllowedSigners_Quotes_AreRemovedOnlyFromAQuotedValue_AndEmptyOptionsAreSkipped()
    {
        using var key = Generate(SshKeyType.Ed25519, 0);
        var signature = await SshSignature.SignAsync(key, Message, "git");

        await Assert.That(SshAllowedSigners.Parse($"dev\"\" {KeyText(key)}").FindPrincipals(signature)).IsEquivalentTo(["dev\"\""]);
        await Assert.That(() => SshAllowedSigners.Parse($"\"\" {KeyText(key)}")).ThrowsExactly<FormatException>().WithMessageContaining("missing principals");
        await Assert.That(SshAllowedSigners.Parse($"dev@example.com namespaces=\"git\",,valid-after=\"20200101\", {KeyText(key)}").Count).IsEqualTo(1);
        await Assert.That(() => SshAllowedSigners.Parse($"\"dev@example.com {KeyText(key)}"))
            .ThrowsExactly<FormatException>().WithMessageContaining("an unterminated quote");
    }

    [Test]
    public async Task NullArguments_AreRejected()
    {
        using var key = Generate(SshKeyType.Ed25519, 0);
        var signature = await SshSignature.SignAsync(key, Message, "git");
        var signers = SshAllowedSigners.Parse($"dev@example.com {KeyText(key)}");
        var stream = new MemoryStream(Message);

        // A null stream is the guard's to reject: hashing it would throw too, but for its own parameter ("source").
        static async Task NullMessage(Func<Task> act)
        {
            var error = await Assert.That(act).ThrowsExactly<ArgumentNullException>();
            await Assert.That(error!.ParamName).IsEqualTo("message");
        }

        await Assert.That(() => SshAllowedSigners.Parse(null!)).ThrowsExactly<ArgumentNullException>();
        await Assert.That(async () => await SshAllowedSigners.LoadAsync(null!)).ThrowsExactly<ArgumentNullException>();
        await Assert.That(async () => await SshAllowedSigners.LoadAsync("   ")).ThrowsExactly<ArgumentException>();
        await Assert.That(() => signers.Verify(null!, "dev@example.com", Message, "git")).ThrowsExactly<ArgumentNullException>();
        await Assert.That(() => signers.Verify(signature, null!, Message, "git")).ThrowsExactly<ArgumentNullException>();
        await Assert.That(() => signers.Verify(signature, "dev@example.com", Message, null!)).ThrowsExactly<ArgumentNullException>();
        await Assert.That(async () => await signers.VerifyAsync(null!, "dev@example.com", stream, "git")).ThrowsExactly<ArgumentNullException>();
        await Assert.That(async () => await signers.VerifyAsync(signature, null!, stream, "git")).ThrowsExactly<ArgumentNullException>();
        await NullMessage(() => signers.VerifyAsync(signature, "dev@example.com", null!, "git"));
        await Assert.That(async () => await signers.VerifyAsync(signature, "dev@example.com", stream, null!)).ThrowsExactly<ArgumentNullException>();
        await Assert.That(() => signers.FindPrincipals(null!)).ThrowsExactly<ArgumentNullException>();

        await Assert.That(async () => await SshSignature.SignAsync(null!, Message, "git")).ThrowsExactly<ArgumentNullException>();
        await Assert.That(async () => await SshSignature.SignAsync(null!, stream, "git")).ThrowsExactly<ArgumentNullException>();
        await NullMessage(() => SshSignature.SignAsync(key, (Stream)null!, "git"));
        await Assert.That(async () => await SshSignature.SignAsync(key, stream, "git", "md5")).ThrowsExactly<ArgumentException>();
        await Assert.That(async () => await SshSignature.SignAsync(key, stream, "")).ThrowsExactly<ArgumentException>();
        await Assert.That(() => signature.Verify(Message, null!)).ThrowsExactly<ArgumentNullException>();
        await NullMessage(() => signature.VerifyAsync(null!, "git"));
        await Assert.That(async () => await signature.VerifyAsync(stream, null!)).ThrowsExactly<ArgumentNullException>();
        await NullMessage(() => signature.VerifyAsync(null!, "git", key.GetPublicKey()));
    }

    [Test]
    public async Task AllowedSigners_CertificateAuthorities()
    {
        using var authority = Generate(SshKeyType.Ed25519, 0);
        using var otherAuthority = Generate(SshKeyType.Ed25519, 0);
        using var key = Generate(SshKeyType.EcdsaNistp256, 0);
        var signers = SshAllowedSigners.Parse($"*@example.com cert-authority {KeyText(authority)}\n");

        async Task<SshSignature> SignWith(SshPrivateKey ca, SshCertificateType type, DateTimeOffset? validBefore = null, DateTimeOffset? validAfter = null)
        {
            var blob = TestKeys.Certificate(ca, key.PublicKey.ToArray(), type, ["dev@example.com", "ops@other.org"], validAfter, validBefore);
            using var certified = type == SshCertificateType.User
                ? key.WithCertificate(SshCertificate.Parse(TestKeys.CertificateLine(blob)))
                : null;
            if (certified is not null)
            {
                return await SshSignature.SignAsync(certified, Message, "git");
            }

            // A host certificate cannot be paired with a key for signing; build the signature by swapping in its blob.
            var plain = (await SshSignature.SignAsync(key, Message, "git")).ToString();
            var raw = Convert.FromBase64String(string.Concat(plain.Split('\n')[1..^2]));
            var publicKey = key.PublicKey.ToArray();
            var at = raw.AsSpan().IndexOf(publicKey);
            byte[] swapped = [.. raw[..(at - 4)], .. Length(blob.Length), .. blob, .. raw[(at + publicKey.Length)..]];
            return SshSignature.Parse($"-----BEGIN SSH SIGNATURE-----\n{Convert.ToBase64String(swapped)}\n-----END SSH SIGNATURE-----\n");
        }

        var signature = await SignWith(authority, SshCertificateType.User);
        await Assert.That(signature.Certificate).IsNotNull();
        await Assert.That(signature.Fingerprint).IsEqualTo(key.Fingerprint);
        await Assert.That(signature.Verify(Message, "git")).IsTrue();
        await Assert.That(signers.Verify(signature, "dev@example.com", Message, "git")).IsTrue();

        // The principal must be in the certificate and allowed by the line.
        await Assert.That(signers.Verify(signature, "qa@example.com", Message, "git")).IsFalse();
        await Assert.That(signers.Verify(signature, "ops@other.org", Message, "git")).IsFalse();
        await Assert.That(signers.FindPrincipals(signature)).IsEquivalentTo(["dev@example.com"]);

        // Another authority, an expired certificate, or a host certificate is not accepted.
        await Assert.That(signers.Verify(await SignWith(otherAuthority, SshCertificateType.User), "dev@example.com", Message, "git")).IsFalse();
        var expired = await SignWith(authority, SshCertificateType.User, DateTimeOffset.UtcNow.AddDays(-1));
        await Assert.That(signers.Verify(expired, "dev@example.com", Message, "git")).IsFalse();
        await Assert.That(signers.Verify(await SignWith(authority, SshCertificateType.Host), "dev@example.com", Message, "git")).IsFalse();

        // The certificate is valid from its first second up to, not including, its last.
        var from = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        var until = new DateTimeOffset(2027, 1, 1, 0, 0, 0, TimeSpan.Zero);
        var dated = await SignWith(authority, SshCertificateType.User, until, from);
        await Assert.That(signers.Verify(dated, "dev@example.com", Message, "git", from)).IsTrue();
        await Assert.That(signers.Verify(dated, "dev@example.com", Message, "git", until.AddSeconds(-1))).IsTrue();
        await Assert.That(signers.Verify(dated, "dev@example.com", Message, "git", until)).IsFalse();
        await Assert.That(signers.Verify(dated, "dev@example.com", Message, "git", from.AddSeconds(-1))).IsFalse();

        // The line's principal patterns are case-sensitive against the certificate's principals too.
        await Assert.That(SshAllowedSigners.Parse($"Dev@example.com cert-authority {KeyText(authority)}\n").FindPrincipals(signature)).IsEmpty();

        // Without cert-authority, the CA's key on the line does not vouch for its certificates.
        var plainLine = SshAllowedSigners.Parse($"*@example.com {KeyText(authority)}");
        await Assert.That(plainLine.Verify(signature, "dev@example.com", Message, "git")).IsFalse();
    }

    [Test]
    public async Task AllowedSigners_IgnoreCertificatePrincipalsThatReadAsSeveralOrAsAPattern()
    {
        // A principal with a comma reads as several to whoever splits the answer as ssh-keygen -Y find-principals prints it, and one
        // with a wildcard as a pattern: a line allowing *@example.com must not vouch for x@other.example through either.
        using var authority = Generate(SshKeyType.Ed25519, 0);
        using var key = Generate(SshKeyType.EcdsaNistp256, 0);
        var signers = SshAllowedSigners.Parse($"*@example.com cert-authority {KeyText(authority)}\n");
        string[] odd = ["x@other.example,alice@example.com", "*@example.com", "dev?@example.com"];
        var blob = TestKeys.Certificate(authority, key.PublicKey.ToArray(), SshCertificateType.User, [.. odd, "dev@example.com"]);
        using var certified = key.WithCertificate(SshCertificate.Parse(TestKeys.CertificateLine(blob)));
        var signature = await SshSignature.SignAsync(certified, Message, "git");

        await Assert.That(signers.FindPrincipals(signature)).IsEquivalentTo(["dev@example.com"]);
        await Assert.That(signers.Verify(signature, "dev@example.com", Message, "git")).IsTrue();
        foreach (var principal in odd)
        {
            await Assert.That(signers.Verify(signature, principal, Message, "git")).IsFalse();
        }
    }

    [Test]
    [Arguments("force-command", "/usr/bin/backup")]
    [Arguments("source-address", "192.0.2.0/24")]
    [Arguments("verify-required", "")] // for FIDO keys, whose signatures SshSharp does not verify
    [Arguments("restriction@example.com", "x")] // unknown: a verifier must refuse what it does not understand
    public async Task AllowedSigners_RefuseACertificateWithACriticalOption(string name, string value)
    {
        using var authority = Generate(SshKeyType.Ed25519, 0);
        using var key = Generate(SshKeyType.EcdsaNistp256, 0);
        var signers = SshAllowedSigners.Parse($"*@example.com cert-authority {KeyText(authority)}\n");

        async Task<SshSignature> SignWith(params (string Name, string Value)[] options)
        {
            var blob = TestKeys.Certificate(authority, key.PublicKey.ToArray(), SshCertificateType.User, ["dev@example.com"], criticalOptions: options);
            using var certified = key.WithCertificate(SshCertificate.Parse(TestKeys.CertificateLine(blob)));
            return await SshSignature.SignAsync(certified, Message, "git");
        }

        var restricted = await SignWith((name, value));
        await Assert.That(restricted.Verify(Message, "git")).IsTrue(); // the signature itself holds; who may sign is the file's to say
        await Assert.That(signers.Verify(restricted, "dev@example.com", Message, "git")).IsFalse();
        await Assert.That(await signers.VerifyAsync(restricted, "dev@example.com", new MemoryStream(Message), "git")).IsFalse();
        await Assert.That(signers.FindPrincipals(restricted)).IsEmpty();

        var plain = await SignWith();
        await Assert.That(signers.Verify(plain, "dev@example.com", Message, "git")).IsTrue();
        await Assert.That(signers.FindPrincipals(plain)).IsEquivalentTo(["dev@example.com"]);
    }

    [Test]
    public async Task AllowedSigners_RefuseACertificateItsAuthoritySignedWithSha1()
    {
        // As OpenSSH master (9327423571): a cert-authority line does not vouch for a certificate the authority signed with ssh-rsa
        // (SHA-1), whatever the authority's key; the same certificate signed with rsa-sha2-256 is accepted.
        using var rsa = System.Security.Cryptography.RSA.Create(2048);
        using var authority = SshPrivateKey.Parse(TestKeys.OpenSshRsa(rsa.ExportParameters(true), out _));
        using var key = Generate(SshKeyType.Ed25519, 0);
        var signers = SshAllowedSigners.Parse($"*@example.com cert-authority {KeyText(authority)}\n");
        var sha2 = TestKeys.Certificate(authority, key.PublicKey.ToArray(), SshCertificateType.User, ["dev@example.com"], authorityAlgorithm: "rsa-sha2-256");

        // The same body, its signature replaced by one over the same bytes with SHA-1 (which this library's keys refuse to make).
        const int sha2SignatureField = 4 + 4 + 12 + 4 + 256; // string(string("rsa-sha2-256") + string(256-byte signature))
        var body = sha2[..^sha2SignatureField];
        var sha1 = rsa.SignData(body, System.Security.Cryptography.HashAlgorithmName.SHA1, System.Security.Cryptography.RSASignaturePadding.Pkcs1);
        byte[] signatureBlob = [.. Length(7), .. "ssh-rsa"u8, .. Length(sha1.Length), .. sha1];
        byte[] sha1Certificate = [.. body, .. Length(signatureBlob.Length), .. signatureBlob];

        async Task<bool> AcceptedAsync(byte[] certificate)
        {
            using var certified = key.WithCertificate(SshCertificate.Parse(TestKeys.CertificateLine(certificate)));
            var signature = await SshSignature.SignAsync(certified, Message, "git");
            return signers.Verify(signature, "dev@example.com", Message, "git");
        }

        await Assert.That(await AcceptedAsync(sha2)).IsTrue();
        await Assert.That(await AcceptedAsync(sha1Certificate)).IsFalse();
    }

    [Test]
    [Arguments("namespaces=\"git\",namespaces=\"file\"")]
    [Arguments("valid-after=\"20260101\",valid-after=\"20270101\"")]
    [Arguments("valid-before=\"20260101\",VALID-BEFORE=\"20270101\"")]
    [Arguments("cert-authority,cert-authority")]
    public async Task ARepeatedOption_RejectsTheFile_AsSshKeygenDoes(string options)
    {
        using var key = Generate(SshKeyType.Ed25519, 0);
        await Assert.That(() => SshAllowedSigners.Parse($"# first\nalice@example.com {options} {KeyText(key)}"))
            .Throws<FormatException>().WithMessageContaining("line 2");
    }

    [Test]
    [Arguments("touch-required")]
    [Arguments("no-touch-required")]
    [Arguments("verify-required")]
    [Arguments("no-verify-required")]
    [Arguments("Touch-Required,verify-required,namespaces=\"git\"")]
    [Arguments("touch-required,no-touch-required")]
    public async Task TheSecurityKeyOptions_AreRead_AndApplyToNoOtherKey(string options)
    {
        // OpenSSH 10.7 (#552). They ask something of a FIDO signature; ssh-keygen ignores them for any other key.
        using var key = Generate(SshKeyType.Ed25519, 0);
        using var other = Generate(SshKeyType.Ed25519, 0);
        var signers = SshAllowedSigners.Parse($"alice@example.com {options} {KeyText(key)}\nbob@example.com {KeyText(other)}");
        await Assert.That(signers.Count).IsEqualTo(2);
        var signature = await SshSignature.SignAsync(key, Message, "git");
        await Assert.That(signers.Verify(signature, "alice@example.com", Message, "git")).IsTrue();
    }

    [Test]
    [Arguments("touch-required=\"yes\"")]
    [Arguments("verify-required=\"\"")]
    [Arguments("no-cert-authority")]
    [Arguments("touch-required,touch-required")]
    public async Task AMalformedSecurityKeyOption_RejectsTheFile(string options)
    {
        using var key = Generate(SshKeyType.Ed25519, 0);
        await Assert.That(() => SshAllowedSigners.Parse($"alice@example.com {options} {KeyText(key)}"))
            .Throws<FormatException>().WithMessageContaining("line 1");
    }

    [Test]
    public async Task FindPrincipals_AnswersFromTheFirstMatchingLine_AsSshKeygenDoes()
    {
        using var key = Generate(SshKeyType.Ed25519, 0);
        using var other = Generate(SshKeyType.Ed25519, 0);
        var signers = SshAllowedSigners.Parse($"""
            nobody@example.com {KeyText(other)}
            old@example.com valid-before="20200101Z" {KeyText(key)}
            first@example.com,first-alias@example.com {KeyText(key)}
            second@example.com {KeyText(key)}
            """);
        var signature = await SshSignature.SignAsync(key, Message, "git");

        // The expired line is skipped; the first line that matches answers, the later one is not merged in.
        await Assert.That(signers.FindPrincipals(signature)).IsEquivalentTo(["first@example.com", "first-alias@example.com"]);
        await Assert.That(signers.FindPrincipals(signature, new DateTimeOffset(2019, 6, 1, 0, 0, 0, TimeSpan.Zero))).IsEquivalentTo(["old@example.com"]);

        // Verification still accepts every line's principals.
        await Assert.That(signers.Verify(signature, "second@example.com", Message, "git")).IsTrue();
    }

    [Test]
    public async Task MalformedAllowedSigners_AreRejected_WithTheLineNumber()
    {
        using var key = Generate(SshKeyType.Ed25519, 0);
        var line = KeyText(key);

        await Assert.That(() => SshAllowedSigners.Parse($"# ok\na@b {line}\nc@d bogus-option {line}")).Throws<FormatException>().WithMessageContaining("line 3");
        await Assert.That(() => SshAllowedSigners.Parse($"a@b valid-after=\"2026\" {line}")).Throws<FormatException>();
        await Assert.That(() => SshAllowedSigners.Parse($"a@b namespaces=\"git {line}")).Throws<FormatException>();
        await Assert.That(() => SshAllowedSigners.Parse("a@b ssh-ed25519 !!!")).Throws<FormatException>();
        await Assert.That(() => SshAllowedSigners.Parse($"a@b ssh-rsa {line.Split(' ')[1]}")).Throws<FormatException>();
        await Assert.That(() => SshAllowedSigners.Parse(line)).Throws<FormatException>();
        await Assert.That(SshAllowedSigners.Parse("\n# nothing\n\n").Count).IsEqualTo(0);
    }

    [Test]
    [MethodDataSource(nameof(Types))]
    public async Task SshKeygen_VerifiesOurSignatures_AndWeVerifyItsSignatures(SshKeyType type, int bits)
    {
        var sshKeygen = FindSshKeygen();
        if (sshKeygen is null)
        {
            Skip.Test("ssh-keygen is not installed.");
            return;
        }

        var directory = Directory.CreateTempSubdirectory("sshsharp-sshsig-");
        try
        {
            using var key = Generate(type, bits);
            var keyPath = Path.Combine(directory.FullName, "id_key");
            await key.SaveAsync(keyPath);
            var allowed = Path.Combine(directory.FullName, "allowed_signers");
            await File.WriteAllTextAsync(allowed, $"signer@example.com namespaces=\"git\" {KeyText(key)}\n");
            var messagePath = Path.Combine(directory.FullName, "message");
            await File.WriteAllBytesAsync(messagePath, Message);

            // Ours, checked by ssh-keygen -Y verify (the message on standard input, as git passes it).
            var ours = Path.Combine(directory.FullName, "ours.sig");
            await File.WriteAllTextAsync(ours, (await SshSignature.SignAsync(key, Message, "git")).ToString());
            var (verified, output) = await RunAsync(sshKeygen, Message, "-Y", "verify", "-f", allowed, "-I", "signer@example.com", "-n", "git", "-s", ours);
            await Assert.That(verified).IsEqualTo(0).Because(output);
            await Assert.That(output).Contains("Good \"git\" signature for signer@example.com");

            var (found, principals) = await RunAsync(sshKeygen, null, "-Y", "find-principals", "-f", allowed, "-s", ours);
            await Assert.That(found).IsEqualTo(0).Because(principals);
            await Assert.That(principals.Trim()).IsEqualTo("signer@example.com");

            // Theirs (ssh-keygen -Y sign writes message.sig), checked here.
            var (signed, signOutput) = await RunAsync(sshKeygen, null, "-Y", "sign", "-f", keyPath, "-n", "git", messagePath);
            await Assert.That(signed).IsEqualTo(0).Because(signOutput);
            var theirs = SshSignature.Parse(await File.ReadAllTextAsync(messagePath + ".sig"));
            var signers = await SshAllowedSigners.LoadAsync(allowed);
            await Assert.That(signers.Verify(theirs, "signer@example.com", Message, "git")).IsTrue();
            await Assert.That(signers.Verify(theirs, "signer@example.com", Message.AsSpan(1), "git")).IsFalse();
            await Assert.That(theirs.ToString()).IsEqualTo(await File.ReadAllTextAsync(messagePath + ".sig"));
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    private static string KeyText(SshPrivateKey key) => $"{key.KeyType} {Convert.ToBase64String(key.PublicKey.Span)}";

    private static byte[] Length(int length) => [(byte)(length >> 24), (byte)(length >> 16), (byte)(length >> 8), (byte)length];

    private static async Task<(int ExitCode, string Output)> RunAsync(string program, byte[]? input, params string[] arguments)
    {
        var start = new ProcessStartInfo(program)
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (var argument in arguments)
        {
            start.ArgumentList.Add(argument);
        }

        using var process = Process.Start(start)!;
        if (input is not null)
        {
            await process.StandardInput.BaseStream.WriteAsync(input);
        }

        process.StandardInput.Close();
        var output = process.StandardOutput.ReadToEndAsync();
        var error = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync();
        return (process.ExitCode, await output + await error);
    }

    private static string? FindSshKeygen()
    {
        var name = OperatingSystem.IsWindows() ? "ssh-keygen.exe" : "ssh-keygen";
        return (Environment.GetEnvironmentVariable("PATH") ?? string.Empty)
            .Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries)
            .Select(dir => Path.Combine(dir, name))
            .FirstOrDefault(File.Exists);
    }
}
