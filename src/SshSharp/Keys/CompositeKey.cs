#if NET10_0_OR_GREATER
using System.Security.Cryptography;
using SshSharp.Crypto;
using SshSharp.Protocol;

namespace SshSharp.Keys;

/// <summary>
/// An ML-DSA hybrid private key (draft-ietf-sshm-composite-sigs): an ML-DSA key and a classic one, which both sign. The classic half is an
/// <see cref="SshPrivateKey"/> of its own type, used here only for this key: the draft forbids sharing a half with another key.
/// </summary>
internal sealed class CompositeKey : SshPrivateKey
{
    private readonly CompositeMlDsa _scheme;
    private readonly MLDsa _mlDsa;
    private readonly SshPrivateKey _classic;

    private CompositeKey(CompositeMlDsa scheme, MLDsa mlDsa, SshPrivateKey classic, string? comment)
        : base(scheme.KeyType, PublicBlob(scheme, mlDsa, classic), comment)
    {
        _scheme = scheme;
        _mlDsa = mlDsa;
        _classic = classic;
        SignatureAlgorithms = [scheme.KeyType];
    }

    internal override IReadOnlyList<string> SignatureAlgorithms { get; }

    public static CompositeKey Generate(CompositeMlDsa scheme, string? comment)
    {
        var seed = RandomNumberGenerator.GetBytes(CompositeMlDsa.SeedSize);
        try
        {
            return Create(scheme, seed, SshPrivateKey.Generate(scheme == CompositeMlDsa.MlDsa44Ed25519 ? SshKeyType.Ed25519 : SshKeyType.EcdsaNistp384), comment);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }
    }

    /// <summary>
    /// Reads the private fields of the OpenSSH key format: the composite public key, then the composite private key, which is the ML-DSA
    /// seed followed by the Ed25519 seed, or by P-384's d as an mpint.
    /// </summary>
    public static CompositeKey Read(CompositeMlDsa scheme, ref SshReader reader)
    {
        var publicKey = reader.ReadString();
        var secret = reader.ReadString();
        if (publicKey.Length < scheme.PublicKeySize || secret.Length < CompositeMlDsa.SeedSize)
        {
            throw Malformed(scheme);
        }

        var comment = PrivateKeyParser.Comment(ref reader); // before there is a key to dispose: a malformed one throws
        var classicPublic = publicKey[scheme.PublicKeySize..];
        var classicSecret = secret[CompositeMlDsa.SeedSize..];
        SshPrivateKey classic;
        if (scheme == CompositeMlDsa.MlDsa44Ed25519)
        {
            if (classicSecret.Length != Ed25519.SeedSize)
            {
                throw Malformed(scheme);
            }

            classic = new Ed25519Key(classicSecret.ToArray(), null);
        }
        else
        {
            var point = new SshReader(classicPublic);
            var scalar = new SshReader(classicSecret);
            var q = point.ReadString();
            var d = scalar.ReadMpint();
            if (!point.IsEmpty || !scalar.IsEmpty)
            {
                throw Malformed(scheme);
            }

            classic = PrivateKeyParser.EcdsaFromFields(NistCurve.P384, q, d, null);
        }

        var key = Create(scheme, secret[..CompositeMlDsa.SeedSize], classic, comment);

        // Both public halves were derived from the private ones (P-384's was checked by the import), so a file that names others is refused.
        try
        {
            var own = new SshReader(key.PublicKey.Span);
            own.ReadString();
            return own.ReadString().SequenceEqual(publicKey) ? key : throw Malformed(scheme);
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

    internal override byte[] Sign(string algorithm, ReadOnlySpan<byte> data)
    {
        if (algorithm != KeyType)
        {
            throw new ArgumentException($"A {KeyType} key cannot sign with '{algorithm}'.", nameof(algorithm));
        }

        var representative = _scheme.Representative(data);
        var mlDsa = new byte[_scheme.SignatureSize];
        _scheme.Sign(_mlDsa, representative, mlDsa);
        var classic = new SshReader(_classic.Sign(_classic.KeyType, representative));
        classic.ReadString(); // the classic algorithm's name, which the composite signature does not carry
        byte[] signature = [.. mlDsa, .. classic.ReadString()];
        return Encode(w =>
        {
            w.WriteString(algorithm);
            w.WriteString(signature);
        });
    }

    internal override void WritePrivateFields(SshWriter writer)
    {
        var own = new SshReader(PublicKey.Span);
        own.ReadString();
        writer.WriteString(own.ReadString());

        // The classic half's own fields hold its secret last: seed || public key for Ed25519, the mpint d for ECDSA.
        using var fields = new ZeroingBufferWriter(1024);
        _classic.WritePrivateFields(new SshWriter(fields));
        var reader = new SshReader(fields.WrittenSpan);
        using var secret = new ZeroingBufferWriter(256);
        var composite = new SshWriter(secret);
        Span<byte> seed = stackalloc byte[CompositeMlDsa.SeedSize];
        try
        {
            _mlDsa.ExportMLDsaPrivateSeed(seed);
            composite.WriteBytes(seed);
            reader.ReadString(); // the Ed25519 public key, or the curve
            if (_scheme == CompositeMlDsa.MlDsa44Ed25519)
            {
                composite.WriteBytes(reader.ReadString()[..Ed25519.SeedSize]);
            }
            else
            {
                reader.ReadString(); // Q
                composite.WriteMpint(reader.ReadMpint());
            }

            writer.WriteString(secret.WrittenSpan);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }
    }

    internal override byte[] ExportPkcs8(string? passphrase) =>
        throw new NotSupportedException($"A {KeyType} key can be written only in the OpenSSH format: PKCS#8 has no form for it.");

    private protected override void DisposeCore()
    {
        _mlDsa.Dispose();
        _classic.Dispose();
    }

    /// <summary>Owns <paramref name="classic"/>, also when it fails.</summary>
    private static CompositeKey Create(CompositeMlDsa scheme, ReadOnlySpan<byte> seed, SshPrivateKey classic, string? comment)
    {
        MLDsa? mlDsa = null;
        try
        {
            mlDsa = scheme.Import(seed);
            return new CompositeKey(scheme, mlDsa, classic, comment);
        }
        catch
        {
            mlDsa?.Dispose();
            classic.Dispose();
            throw;
        }
    }

    /// <summary><c>string key type, string (ML-DSA public key || classic)</c>: the 32 Ed25519 bytes, or P-384's point as a string.</summary>
    private static byte[] PublicBlob(CompositeMlDsa scheme, MLDsa mlDsa, SshPrivateKey classic)
    {
        var reader = new SshReader(classic.PublicKey.Span);
        reader.ReadString(); // key type
        if (scheme == CompositeMlDsa.MlDsa87P384)
        {
            reader.ReadString(); // curve
        }

        var last = reader.ReadString().ToArray();
        var composite = Encode(w =>
        {
            w.WriteBytes(mlDsa.ExportMLDsaPublicKey());
            if (scheme == CompositeMlDsa.MlDsa87P384)
            {
                w.WriteString(last);
            }
            else
            {
                w.WriteBytes(last);
            }
        });
        return Encode(w =>
        {
            w.WriteString(scheme.KeyType);
            w.WriteString(composite);
        });
    }

    private static FormatException Malformed(CompositeMlDsa scheme) => new($"The {scheme.KeyType} private key is malformed.");
}
#endif
