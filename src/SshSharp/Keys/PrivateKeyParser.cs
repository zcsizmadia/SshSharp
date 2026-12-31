using System.Formats.Asn1;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using SshSharp.Crypto;
using SshSharp.Protocol;

namespace SshSharp.Keys;

/// <summary>Reads private keys from the OpenSSH key format and from PEM (PKCS#8, PKCS#1, SEC1).</summary>
internal static class PrivateKeyParser
{
    private const int MinimumRsaBits = 2048;
    private const string OpenSshBegin = "-----BEGIN OPENSSH PRIVATE KEY-----";
    private const string OpenSshEnd = "-----END OPENSSH PRIVATE KEY-----";
    private static readonly byte[] OpenSshMagic = "openssh-key-v1\0"u8.ToArray();

    private const string OidRsa = "1.2.840.113549.1.1.1";
    private const string OidEc = "1.2.840.10045.2.1";
    private const string OidEd25519 = "1.3.101.112";

    public static SshPrivateKey Parse(string text, string? passphrase) => SelfChecked(ParseUnchecked(text, passphrase));

    private static SshPrivateKey ParseUnchecked(string text, string? passphrase)
    {
        try
        {
            if (text.Contains(OpenSshBegin, StringComparison.Ordinal))
            {
                return ParseOpenSsh(text, passphrase);
            }

            if (text.TrimStart().StartsWith("PuTTY-User-Key-File-", StringComparison.Ordinal))
            {
                return PuttyKeyParser.Parse(text.TrimStart(), passphrase);
            }

            if (text.Contains("-----BEGIN ENCRYPTED PRIVATE KEY-----", StringComparison.Ordinal))
            {
                return ParseEncryptedPkcs8(text, passphrase);
            }

            if (text.Contains("-----BEGIN PRIVATE KEY-----", StringComparison.Ordinal))
            {
                return ParsePkcs8(text);
            }

            if (text.Contains("Proc-Type: 4,ENCRYPTED", StringComparison.Ordinal))
            {
                return ParseLegacyEncryptedPem(text, passphrase);
            }

            if (text.Contains("-----BEGIN RSA PRIVATE KEY-----", StringComparison.Ordinal))
            {
                var rsa = RSA.Create();
                return Import(rsa, () => rsa.ImportFromPem(text), () => FromRsa(rsa, null));
            }

            if (text.Contains("-----BEGIN EC PRIVATE KEY-----", StringComparison.Ordinal))
            {
                var der = PemBlock(text, "EC PRIVATE KEY");
                try
                {
                    var ecdsa = ECDsa.Create();
                    void ImportAll()
                    {
                        if (!ImportSec1(ecdsa, der))
                        {
                            throw new CryptographicException("The EC private key has trailing data.");
                        }
                    }

                    return Import(ecdsa, ImportAll, () => FromEcdsa(ecdsa, null));
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(der);
                }
            }

            throw new FormatException("Not a supported private key format (expected an OpenSSH, PKCS#8, PKCS#1 or SEC1 private key).");
        }
        catch (SshProtocolException ex)
        {
            throw new FormatException($"The private key is malformed: {ex.Message}", ex);
        }
    }

    // ---- OpenSSH format (PROTOCOL.key) ----

    private static SshPrivateKey ParseOpenSsh(string text, string? passphrase)
    {
        var start = text.IndexOf(OpenSshBegin, StringComparison.Ordinal) + OpenSshBegin.Length;
        var end = text.IndexOf(OpenSshEnd, start, StringComparison.Ordinal);
        if (end < 0)
        {
            throw new FormatException("The OpenSSH private key has no END line.");
        }

        byte[] data;
        try
        {
            data = Convert.FromBase64String(text[start..end]);
        }
        catch (FormatException ex)
        {
            throw new FormatException("The OpenSSH private key is not valid base64.", ex);
        }

        try
        {
            if (!data.AsSpan().StartsWith(OpenSshMagic))
            {
                throw new FormatException("Not an OpenSSH private key (bad magic).");
            }

            var reader = new SshReader(data.AsSpan(OpenSshMagic.Length));
            var cipher = reader.ReadUtf8String();
            var kdf = reader.ReadUtf8String();
            var kdfOptions = reader.ReadString();
            if (reader.ReadUInt32() != 1)
            {
                throw new FormatException("OpenSSH key files with more than one key are not supported.");
            }

            var publicBlob = reader.ReadString().ToArray();
            var privateSection = reader.ReadString();

            SshPrivateKey key;
            if (cipher == "none" && kdf == "none")
            {
                key = ParseOpenSshPrivate(privateSection);
            }
            else
            {
                RefuseUnreadableType(publicBlob);

                // AEAD ciphers append their tag after the encrypted section.
                var decrypted = OpenSshKeyDecryptor.Decrypt(cipher, kdf, kdfOptions, privateSection, ref reader, passphrase);
                try
                {
                    key = ParseOpenSshPrivate(decrypted);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(decrypted);
                }
            }

            return Checked(key, k => k.PublicKey.Span.SequenceEqual(publicBlob), "The OpenSSH private key does not match its public key.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(data);
        }
    }

    internal static SshPrivateKey ParseOpenSshPrivate(ReadOnlySpan<byte> section)
    {
        var reader = new SshReader(section);
        var check1 = reader.ReadUInt32();
        var check2 = reader.ReadUInt32();
        if (check1 != check2)
        {
            throw new FormatException("The private key check values differ (wrong passphrase or a corrupt file).");
        }

        var type = reader.ReadUtf8String();
        SshPrivateKey key;
        switch (type)
        {
            case SshAlgorithms.SshEd25519:
            {
                var publicKey = reader.ReadString();
                var secret = reader.ReadString(); // seed || public key
                if (publicKey.Length != Ed25519.PublicKeySize || secret.Length != 64 || !secret[32..].SequenceEqual(publicKey))
                {
                    throw new FormatException("The Ed25519 private key is malformed.");
                }

                key = new SshPrivateKey.Ed25519Key(secret[..32].ToArray(), Comment(ref reader));
                break;
            }

            case SshAlgorithms.EcdsaNistp256 or SshAlgorithms.EcdsaNistp384 or SshAlgorithms.EcdsaNistp521:
            {
                var curve = reader.ReadUtf8String() switch
                {
                    "nistp256" => NistCurve.P256,
                    "nistp384" => NistCurve.P384,
                    "nistp521" => NistCurve.P521,
                    var other => throw new FormatException($"Unsupported ECDSA curve '{other}'."),
                };
                var point = reader.ReadString();
                var d = reader.ReadMpint();
                if ("ecdsa-sha2-" + curve.Name != type)
                {
                    throw new FormatException("The ECDSA private key is malformed.");
                }

                key = EcdsaFromFields(curve, point, d, Comment(ref reader));
                break;
            }

            case "ssh-rsa":
            {
                var n = reader.ReadMpint();
                var e = reader.ReadMpint();
                var d = reader.ReadMpint();
                var iqmp = reader.ReadMpint();
                var p = reader.ReadMpint();
                var q = reader.ReadMpint();
                RequireRsaSize(n.TrimStart((byte)0).Length * 8);
                key = SshPrivateKey.RsaKey.FromComponents(n, e, d, iqmp, p, q, Comment(ref reader));
                break;
            }

            case SshAlgorithms.MlDsa44Ed25519 or SshAlgorithms.MlDsa87P384:
            {
                if (!CompositeMlDsa.IsSupported)
                {
                    throw new FormatException(CompositeMlDsa.NotSupported(type).Message);
                }

#if NET10_0_OR_GREATER
                key = CompositeKey.Read(type == SshAlgorithms.MlDsa44Ed25519 ? CompositeMlDsa.MlDsa44Ed25519 : CompositeMlDsa.MlDsa87P384, ref reader);
                break;
#else
                goto default;
#endif
            }

            default:
                throw new FormatException($"Unsupported private key type '{type}'.");
        }

        // Padding is 1, 2, 3, ... up to the cipher block size.
        var padding = reader.Remaining;
        for (var i = 0; i < padding.Length; i++)
        {
            if (padding[i] != (byte)(i + 1))
            {
                key.Dispose();
                throw new FormatException("The private key padding is invalid.");
            }
        }

        return key;
    }

    /// <summary>
    /// Returns <paramref name="key"/> when <paramref name="valid"/> says so; otherwise, or if the check itself throws, disposes it (clearing
    /// its material) and throws.
    /// </summary>
    internal static SshPrivateKey Checked(SshPrivateKey key, Func<SshPrivateKey, bool> valid, string message)
    {
        try
        {
            return valid(key) ? key : throw new FormatException(message);
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

    /// <summary>
    /// The public key in an encrypted file is in clear, so a type that cannot be used is refused before the passphrase is needed: nobody is
    /// asked for the passphrase of a security key's file, or of an ML-DSA hybrid where the platform has no ML-DSA (both default identity files).
    /// </summary>
    private static void RefuseUnreadableType(byte[] publicBlob)
    {
        var type = new SshReader(publicBlob).ReadUtf8String();
        if (type is SshAlgorithms.MlDsa44Ed25519 or SshAlgorithms.MlDsa87P384 && !CompositeMlDsa.IsSupported)
        {
            throw new FormatException(CompositeMlDsa.NotSupported(type).Message);
        }

        if (type is "sk-ssh-ed25519@openssh.com" or "sk-ecdsa-sha2-nistp256@openssh.com" or SshAlgorithms.SkEcdsaNistp384)
        {
            throw new FormatException($"Unsupported private key type '{type}'.");
        }
    }

    internal static SshPrivateKey.EcdsaKey EcdsaFromFields(NistCurve curve, ReadOnlySpan<byte> point, ReadOnlySpan<byte> d, string? comment)
    {
        if (point.Length != 1 + (2 * curve.FieldSize) || point[0] != 4 || d.Length > curve.FieldSize)
        {
            throw new FormatException("The ECDSA private key is malformed.");
        }

        var parameters = new ECParameters
        {
            Curve = curve.Curve,
            Q = new ECPoint { X = point.Slice(1, curve.FieldSize).ToArray(), Y = point[(1 + curve.FieldSize)..].ToArray() },
            D = new byte[curve.FieldSize],
        };
        d.CopyTo(parameters.D.AsSpan(curve.FieldSize - d.Length));
        var ecdsa = ECDsa.Create();
        try
        {
            ecdsa.ImportParameters(parameters);
        }
        catch (Exception ex) when (ex is CryptographicException or PlatformNotSupportedException)
        {
            ecdsa.Dispose();
            throw new FormatException("The ECDSA private key is not valid for its curve.", ex);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(parameters.D);
        }

        return new SshPrivateKey.EcdsaKey(curve, ecdsa, comment);
    }

    internal static string? Comment(ref SshReader reader)
    {
        var comment = Encoding.UTF8.GetString(reader.ReadString());
        return comment.Length == 0 ? null : comment;
    }

    // ---- PEM ----

    private static SshPrivateKey ParsePkcs8(string text)
    {
        var der = PemBody(text, "PRIVATE KEY");
        try
        {
            switch (Pkcs8Algorithm(der))
            {
                case OidRsa:
                {
                    var rsa = RSA.Create();
                    return Import(rsa, () => rsa.ImportPkcs8PrivateKey(der, out _), () => FromRsa(rsa, null));
                }

                case OidEc:
                {
                    var ecdsa = ECDsa.Create();
                    return Import(ecdsa, () => ecdsa.ImportPkcs8PrivateKey(der, out _), () => FromEcdsa(ecdsa, null));
                }

                case OidEd25519:
                    return new SshPrivateKey.Ed25519Key(Ed25519Seed(der), null);

                case var other:
                    throw new FormatException($"Unsupported PKCS#8 key algorithm {other}.");
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(der);
        }
    }

    private static SshPrivateKey ParseEncryptedPkcs8(string text, string? passphrase)
    {
        if (string.IsNullOrEmpty(passphrase))
        {
            throw new FormatException("The private key is encrypted; a passphrase is required.");
        }

        // The framework decrypts PKCS#8 for RSA and ECDSA keys; try each.
        var rsa = RSA.Create();
        try
        {
            rsa.ImportFromEncryptedPem(text, passphrase);
            return FromRsa(rsa, null);
        }
        catch (Exception ex) when (ex is CryptographicException or OverflowException or PlatformNotSupportedException)
        {
            rsa.Dispose();
        }

        var ecdsa = ECDsa.Create();
        try
        {
            ecdsa.ImportFromEncryptedPem(text, passphrase);
            return FromEcdsa(ecdsa, null);
        }
        catch (Exception ex) when (ex is CryptographicException or PlatformNotSupportedException)
        {
            ecdsa.Dispose();
            throw new FormatException("Could not decrypt the private key: the passphrase is wrong, or it is not an RSA or ECDSA key.", ex);
        }
    }

    /// <summary>
    /// A traditional encrypted PEM key (<c>Proc-Type: 4,ENCRYPTED</c>), as <c>ssh-keygen -m PEM</c> and OpenSSL's <c>-traditional</c>
    /// output write it: PKCS#1 (RSA) or SEC1 (ECDSA) DER under AES-CBC (<see cref="LegacyPemKeyDecryptor"/>).
    /// </summary>
    private static SshPrivateKey ParseLegacyEncryptedPem(string text, string? passphrase)
    {
        var isRsa = text.Contains("-----BEGIN RSA PRIVATE KEY-----", StringComparison.Ordinal);
        if (!isRsa && !text.Contains("-----BEGIN EC PRIVATE KEY-----", StringComparison.Ordinal))
        {
            throw new FormatException("Only RSA and EC keys are read from encrypted traditional PEM files.");
        }

        var der = LegacyPemKeyDecryptor.Decrypt(text, isRsa ? "RSA PRIVATE KEY" : "EC PRIVATE KEY", passphrase);
        try
        {
            if (isRsa)
            {
                var rsa = RSA.Create();
                return ImportDecrypted(rsa, () => { rsa.ImportRSAPrivateKey(der, out var read); return read == der.Length; }, () => FromRsa(rsa, null));
            }

            var ecdsa = ECDsa.Create();
            return ImportDecrypted(ecdsa, () => ImportSec1(ecdsa, der), () => FromEcdsa(ecdsa, null));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(der);
        }
    }

    /// <summary>
    /// Imports decrypted DER. A wrong passphrase that happens to leave valid CBC padding (about one in 256) gives bytes that are not a key,
    /// or not only a key, so a failure here is reported as a wrong passphrase too.
    /// </summary>
    private static SshPrivateKey ImportDecrypted(IDisposable algorithm, Func<bool> import, Func<SshPrivateKey> create)
    {
        const string Message = "Could not decrypt the private key: the passphrase is wrong, or the file is corrupt.";
        try
        {
            return import() ? create() : throw new FormatException(Message);
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException or OverflowException or PlatformNotSupportedException)
        {
            algorithm.Dispose();
            throw new FormatException(Message, ex);
        }
        catch
        {
            algorithm.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Imports a SEC1 ECPrivateKey (RFC 5915) and returns whether it was all of <paramref name="der"/>. The key is first put in the form
    /// every platform imports (<see cref="NormalizeSec1"/>).
    /// </summary>
    private static bool ImportSec1(ECDsa ecdsa, byte[] der)
    {
        var normalized = NormalizeSec1(der);
        try
        {
            ecdsa.ImportECPrivateKey(normalized, out var read);
            return read == normalized.Length;
        }
        finally
        {
            if (!ReferenceEquals(normalized, der))
            {
                CryptographicOperations.ZeroMemory(normalized);
            }
        }
    }

    // The SEC1 curve OIDs and field primes of the NIST curves SSH uses.
    private static readonly (string Oid, NistCurve Curve, BigInteger Prime)[] Sec1Curves =
    [
        ("1.2.840.10045.3.1.7", NistCurve.P256, (BigInteger.One << 256) - (BigInteger.One << 224) + (BigInteger.One << 192) + (BigInteger.One << 96) - 1),
        ("1.3.132.0.34", NistCurve.P384, (BigInteger.One << 384) - (BigInteger.One << 128) - (BigInteger.One << 96) + (BigInteger.One << 32) - 1),
        ("1.3.132.0.35", NistCurve.P521, (BigInteger.One << 521) - 1),
    ];

    /// <summary>
    /// <paramref name="der"/> rewritten as .NET imports it everywhere, or <paramref name="der"/> itself when it needs nothing (or is not
    /// something this can fix, which the import then reports). LibreSSL, and so OpenSSH for Windows and macOS, writes keys two ways
    /// .NET refuses: the private key without its leading zero bytes (about half of all nistp521 keys have 65 bytes, not 66), though
    /// RFC 5915 fixes its length to the curve order's; and on macOS the curve as explicit parameters rather than its OID, which macOS
    /// does not import. The key is put back with its full length and the named curve. A curve is recognized by its field prime alone:
    /// the key is then used on the named curve, and the public key in the file must match the private key there (the import and the
    /// signing check after it make sure), so explicit parameters that differ in anything else cannot make another curve be used.
    /// </summary>
    private static byte[] NormalizeSec1(byte[] der)
    {
        try
        {
            var outer = new AsnReader(der, AsnEncodingRules.DER);
            var sequence = outer.ReadSequence();
            var version = sequence.ReadEncodedValue();
            if (outer.HasData || !sequence.TryReadPrimitiveOctetString(out var d))
            {
                return der;
            }

            var parametersTag = new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true);
            var publicKeyTag = new Asn1Tag(TagClass.ContextSpecific, 1, isConstructed: true);
            var curveIndex = -1;
            var explicitParameters = false;
            if (sequence.HasData && sequence.PeekTag() == parametersTag)
            {
                var parameters = sequence.ReadSequence(parametersTag);
                if (parameters.PeekTag() == Asn1Tag.ObjectIdentifier)
                {
                    var oid = parameters.ReadObjectIdentifier();
                    curveIndex = Array.FindIndex(Sec1Curves, c => c.Oid == oid);
                }
                else
                {
                    // ECParameters (SEC1 C.2): version, fieldID { prime-field, p }, then the curve, base point, order and cofactor.
                    var ecParameters = parameters.ReadSequence();
                    ecParameters.ReadInteger();
                    var field = ecParameters.ReadSequence();
                    if (field.ReadObjectIdentifier() == "1.2.840.10045.1.1")
                    {
                        var prime = field.ReadInteger();
                        curveIndex = Array.FindIndex(Sec1Curves, c => c.Prime == prime);
                        explicitParameters = true;
                    }
                }
            }

            ReadOnlyMemory<byte>? publicKey = sequence.HasData && sequence.PeekTag() == publicKeyTag ? sequence.ReadEncodedValue() : null;
            if (sequence.HasData || curveIndex < 0)
            {
                return der;
            }

            var known = Sec1Curves[curveIndex];
            if (d.Length > known.Curve.FieldSize || (d.Length == known.Curve.FieldSize && !explicitParameters))
            {
                return der;
            }

            var size = known.Curve.FieldSize;
            var key = new byte[size];
            var writer = new AsnWriter(AsnEncodingRules.DER);
            try
            {
                d.Span.CopyTo(key.AsSpan(size - d.Length));
                using (writer.PushSequence())
                {
                    writer.WriteEncodedValue(version.Span);
                    writer.WriteOctetString(key);
                    using (writer.PushSequence(parametersTag))
                    {
                        writer.WriteObjectIdentifier(known.Oid);
                    }

                    if (publicKey is { } point)
                    {
                        writer.WriteEncodedValue(point.Span);
                    }
                }

                return writer.Encode();
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
                writer.Reset();
            }
        }
        catch (AsnContentException)
        {
            return der;
        }
    }

    /// <summary>The DER of the first PEM block labelled <paramref name="label"/>, skipping others (an <c>EC PARAMETERS</c> block before it).</summary>
    private static byte[] PemBlock(string text, string label)
    {
        var rest = text.AsSpan();
        while (PemEncoding.TryFind(rest, out var fields))
        {
            if (rest[fields.Label].SequenceEqual(label))
            {
                var der = new byte[fields.DecodedDataLength];
                return Convert.TryFromBase64Chars(rest[fields.Base64Data], der, out _) ? der : throw new FormatException($"The PEM '{label}' block is not valid base64.");
            }

            rest = rest[fields.Location.End..];
        }

        throw new FormatException($"Expected a PEM '{label}' block.");
    }

    /// <summary>
    /// Signs and verifies once. Platforms differ in how much they check when a key is imported (macOS accepts some inconsistent RSA keys
    /// that then fail to sign), so every RSA and ECDSA key is proven usable here, and a broken one is a format error on every platform.
    /// </summary>
    private static SshPrivateKey SelfChecked(SshPrivateKey key)
    {
        if (key is SshPrivateKey.Ed25519Key)
        {
            return key; // its public key was derived from the seed and compared already
        }

        try
        {
            var data = "SshSharp private key consistency check"u8;
            var algorithm = key.SignatureAlgorithms[0];
            if (VerifyingKey.Parse(key.PublicKey.Span).VerifySignature(algorithm, key.Sign(algorithm, data), data))
            {
                return key;
            }
        }
        catch (Exception ex) when (ex is CryptographicException or SshProtocolException)
        {
            // Reported below.
        }

        key.Dispose();
        throw new FormatException("The private key is inconsistent: its parts do not form a usable key.");
    }

    private static SshPrivateKey Import(IDisposable algorithm, Action import, Func<SshPrivateKey> create)
    {
        try
        {
            import();
            return create();
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException or OverflowException or PlatformNotSupportedException)
        {
            algorithm.Dispose();
            throw new FormatException("The PEM private key could not be read.", ex);
        }
        catch
        {
            algorithm.Dispose();
            throw;
        }
    }

    private static SshPrivateKey.RsaKey FromRsa(RSA rsa, string? comment)
    {
        RequireRsaSize(rsa.KeySize);
        return new SshPrivateKey.RsaKey(rsa, comment);
    }

    private static SshPrivateKey.EcdsaKey FromEcdsa(ECDsa ecdsa, string? comment)
    {
        var curve = ecdsa.ExportParameters(false).Curve;
        var nist = curve.Oid?.Value switch
        {
            "1.2.840.10045.3.1.7" => NistCurve.P256,
            "1.3.132.0.34" => NistCurve.P384,
            "1.3.132.0.35" => NistCurve.P521,
            _ => ecdsa.KeySize switch
            {
                256 => NistCurve.P256,
                384 => NistCurve.P384,
                521 => NistCurve.P521,
                _ => throw new FormatException("Only nistp256, nistp384 and nistp521 ECDSA keys are supported."),
            },
        };
        return new SshPrivateKey.EcdsaKey(nist, ecdsa, comment);
    }

    private static void RequireRsaSize(int bits)
    {
        if (bits < MinimumRsaBits)
        {
            throw new FormatException($"RSA keys must be at least {MinimumRsaBits} bits; this one is {bits}.");
        }

        // Checked here, before the key is built or used, as OpenSSH checks a key read from PEM against its limit before any arithmetic.
        // The self-check's public key parse would refuse it too, but only after a private-key operation on a modulus of any size.
        if (bits > VerifyingKey.MaxRsaBits)
        {
            throw new FormatException($"RSA keys may have at most {VerifyingKey.MaxRsaBits} bits; this one has {bits}.");
        }
    }

    private static byte[] PemBody(string text, string label)
    {
        if (!PemEncoding.TryFind(text, out var fields) || text[fields.Label] != label)
        {
            throw new FormatException($"Expected a PEM '{label}' block.");
        }

        return Convert.FromBase64String(text[fields.Base64Data]);
    }

    /// <summary>The algorithm OID of a PKCS#8 PrivateKeyInfo.</summary>
    private static string Pkcs8Algorithm(byte[] der)
    {
        try
        {
            var info = new AsnReader(der, AsnEncodingRules.DER).ReadSequence();
            info.ReadInteger(); // version
            return info.ReadSequence().ReadObjectIdentifier();
        }
        catch (AsnContentException ex)
        {
            throw new FormatException("The PKCS#8 key is malformed.", ex);
        }
    }

    /// <summary>RFC 8410: the Ed25519 private key is an OCTET STRING holding an OCTET STRING with the 32-byte seed.</summary>
    private static byte[] Ed25519Seed(byte[] der)
    {
        try
        {
            var info = new AsnReader(der, AsnEncodingRules.DER).ReadSequence();
            info.ReadInteger();
            info.ReadSequence();
            var wrapped = info.ReadOctetString();
            var seed = new AsnReader(wrapped, AsnEncodingRules.DER).ReadOctetString();
            CryptographicOperations.ZeroMemory(wrapped);
            return seed.Length == Ed25519.SeedSize ? seed : throw new FormatException("The Ed25519 PKCS#8 key must hold a 32-byte seed.");
        }
        catch (AsnContentException ex)
        {
            throw new FormatException("The Ed25519 PKCS#8 key is malformed.", ex);
        }
    }
}
