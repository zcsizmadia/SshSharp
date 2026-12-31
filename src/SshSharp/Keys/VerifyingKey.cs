using System.Buffers;
using System.Security.Cryptography;
using SshSharp.Crypto;
using SshSharp.Protocol;

namespace SshSharp.Keys;

/// <summary>
/// An SSH public key (RFC 4253 section 6.6): parses the wire blob and verifies signatures made by the matching private key under a
/// negotiated algorithm. The library's own checks (host keys, certificates, signers) use it directly; the public
/// <see cref="SshPublicKey"/> wraps it.
/// </summary>
internal abstract class VerifyingKey
{
    /// <summary>
    /// The largest RSA modulus accepted, in bits, as OpenSSH's <c>SSH_RSA_MAXIMUM_MODULUS_SIZE</c>. Without it only the 8 KiB blob cap
    /// bounds a key, and a verification with a 64000-bit modulus that a server or a file chose costs far more than with any real key.
    /// </summary>
    internal const int MaxRsaBits = 16384;

    protected VerifyingKey(string keyType, ReadOnlyMemory<byte> blob)
    {
        KeyType = keyType;
        Blob = blob;
    }

    /// <summary>The key type name, for example <c>ssh-ed25519</c>.</summary>
    public string KeyType { get; }

    /// <summary>The wire encoding of the key.</summary>
    public ReadOnlyMemory<byte> Blob { get; }

    /// <summary>The key size in bits (256 for Ed25519, the curve size for ECDSA, the modulus size for RSA, and what
    /// <c>ssh-keygen -l</c> prints for the ML-DSA hybrids), for key-strength policy checks.</summary>
    public abstract int KeySizeBits { get; }

    /// <summary>The OpenSSH-style SHA-256 fingerprint: <c>SHA256:</c> followed by unpadded base64.</summary>
    public string Fingerprint => "SHA256:" + Convert.ToBase64String(SHA256.HashData(Blob.Span)).TrimEnd('=');

    /// <summary>Parses a public key blob. Throws <see cref="SshProtocolException"/> for malformed or unsupported keys.</summary>
    public static VerifyingKey Parse(ReadOnlySpan<byte> blob)
    {
        var reader = new SshReader(blob);
        var type = reader.ReadUtf8String();
        var copy = blob.ToArray();
        VerifyingKey key = type switch
        {
            SshAlgorithms.SshEd25519 => ParseEd25519(ref reader, copy),
            SshAlgorithms.EcdsaNistp256 or SshAlgorithms.EcdsaNistp384 or SshAlgorithms.EcdsaNistp521 => ParseEcdsa(type, ref reader, copy),
            "ssh-rsa" => ParseRsa(ref reader, copy),
            SshAlgorithms.MlDsa44Ed25519 => ParseComposite(CompositeMlDsa.MlDsa44Ed25519, ref reader, copy),
            SshAlgorithms.MlDsa87P384 => ParseComposite(CompositeMlDsa.MlDsa87P384, ref reader, copy),
            _ => throw new SshProtocolException($"Unsupported host key type '{ServerText.Clean(type, 64)}'."),
        };
        if (!reader.IsEmpty)
        {
            throw new SshProtocolException("Trailing data after the public key.");
        }

        return key;
    }

    /// <summary>
    /// Verifies <paramref name="signatureBlob"/> (<c>string type || string signature</c>) over <paramref name="data"/>.
    /// <paramref name="algorithm"/> is the negotiated signature algorithm and must match the type inside the blob.
    /// Returns false for any mismatch or malformed signature.
    /// </summary>
    public bool VerifySignature(string algorithm, ReadOnlySpan<byte> signatureBlob, ReadOnlySpan<byte> data)
    {
        try
        {
            var reader = new SshReader(signatureBlob);
            var type = reader.ReadUtf8String();
            var signature = reader.ReadString();
            if (!reader.IsEmpty || type != algorithm || !SupportsAlgorithm(algorithm))
            {
                return false;
            }

            return VerifyRaw(algorithm, signature, data);
        }
        catch (SshProtocolException)
        {
            return false;
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    /// <summary>Whether this platform can check the key's signatures: false for an ML-DSA hybrid where it has no ML-DSA.</summary>
    public virtual bool CanVerify => true;

    /// <summary>Whether this key can verify signatures made with <paramref name="algorithm"/>.</summary>
    protected abstract bool SupportsAlgorithm(string algorithm);

    /// <summary>Verifies the algorithm-specific signature bytes.</summary>
    protected abstract bool VerifyRaw(string algorithm, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> data);

    private static Ed25519PublicKey ParseEd25519(ref SshReader reader, byte[] blob)
    {
        var key = reader.ReadString();
        if (key.Length != Ed25519.PublicKeySize)
        {
            throw new SshProtocolException("An Ed25519 public key must be 32 bytes.");
        }

        return new Ed25519PublicKey(key.ToArray(), blob);
    }

    private static EcdsaPublicKey ParseEcdsa(string type, ref SshReader reader, byte[] blob)
    {
        var curve = NistCurve.FromSshName(type["ecdsa-sha2-".Length..]);
        var id = reader.ReadUtf8String();
        var point = reader.ReadString();
        if (id != curve.Name)
        {
            throw new SshProtocolException($"Curve '{ServerText.Clean(id, 64)}' does not match key type '{type}'.");
        }

        return EcdsaFromPoint(type, curve, point, blob);
    }

    /// <summary>
    /// An ML-DSA hybrid key: <c>string (ML-DSA public key || classic)</c>, where the classic half is the 32 Ed25519 bytes, or P-384's
    /// point as a string. It is read on every platform; checking a signature needs the platform's ML-DSA.
    /// </summary>
    private static CompositePublicKey ParseComposite(CompositeMlDsa scheme, ref SshReader reader, byte[] blob)
    {
        var composite = reader.ReadString();
        if (composite.Length < scheme.PublicKeySize)
        {
            throw new SshProtocolException($"The {scheme.KeyType} public key is too short.");
        }

        var half = composite[scheme.PublicKeySize..];
        VerifyingKey classic;
        if (scheme == CompositeMlDsa.MlDsa44Ed25519)
        {
            if (half.Length != Ed25519.PublicKeySize)
            {
                throw new SshProtocolException("An Ed25519 public key must be 32 bytes.");
            }

            classic = new Ed25519PublicKey(half.ToArray(), []);
        }
        else
        {
            var point = new SshReader(half);
            classic = EcdsaFromPoint(SshAlgorithms.EcdsaNistp384, NistCurve.P384, point.ReadString(), []);
            if (!point.IsEmpty)
            {
                throw new SshProtocolException("Trailing data after the public key.");
            }
        }

        return new CompositePublicKey(scheme, composite[..scheme.PublicKeySize].ToArray(), classic, blob);
    }

    private static EcdsaPublicKey EcdsaFromPoint(string type, NistCurve curve, ReadOnlySpan<byte> point, byte[] blob)
    {
        var fieldSize = curve.FieldSize;
        if (point.Length != 1 + (2 * fieldSize) || point[0] != 4)
        {
            throw new SshProtocolException("An ECDSA public key must be an uncompressed point.");
        }

        var x = point.Slice(1, fieldSize);
        var y = point[(1 + fieldSize)..];
        if (!curve.IsOnCurve(x, y))
        {
            throw new SshProtocolException("The ECDSA public key is not a point on the curve.");
        }

        var parameters = new ECParameters { Curve = curve.Curve, Q = new ECPoint { X = x.ToArray(), Y = y.ToArray() } };
        return new EcdsaPublicKey(type, parameters, fieldSize, blob);
    }

    private static RsaPublicKey ParseRsa(ref SshReader reader, byte[] blob)
    {
        var exponent = reader.ReadMpint().TrimStart((byte)0).ToArray();
        var modulus = reader.ReadMpint().TrimStart((byte)0).ToArray();
        if (modulus.Length < 64 || (modulus[^1] & 1) == 0)
        {
            throw new SshProtocolException("The RSA public key is too small or malformed.");
        }

        var bits = (modulus.Length * 8) - System.Numerics.BitOperations.LeadingZeroCount((uint)modulus[0]) + 24;
        if (bits > MaxRsaBits)
        {
            throw new SshProtocolException($"The RSA public key has {bits} bits; at most {MaxRsaBits} are accepted.");
        }

        // e = 1 makes every signature trivially forgeable; e must be odd and at least 3 (OpenSSH checks the same), and far below n.
        if (exponent.Length == 0 || (exponent[^1] & 1) == 0 || (exponent.Length == 1 && exponent[0] < 3) || exponent.Length > 8)
        {
            throw new SshProtocolException("The RSA public exponent is invalid.");
        }

        return new RsaPublicKey(new RSAParameters { Exponent = exponent, Modulus = modulus }, blob);
    }

    /// <summary>A signature is the ML-DSA half, then the classic half as its own algorithm encodes it; both must verify.</summary>
    private sealed class CompositePublicKey(CompositeMlDsa scheme, byte[] mlDsaKey, VerifyingKey classic, byte[] blob) : VerifyingKey(scheme.KeyType, blob)
    {
        public override int KeySizeBits => scheme == CompositeMlDsa.MlDsa44Ed25519 ? 512 : 640;

        public override bool CanVerify => CompositeMlDsa.IsSupported;

        protected override bool SupportsAlgorithm(string algorithm) => algorithm == KeyType;

        protected override bool VerifyRaw(string algorithm, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> data)
        {
            if (signature.Length <= scheme.SignatureSize)
            {
                return false;
            }

            var representative = scheme.Representative(data);
            return scheme.Verify(mlDsaKey, representative, signature[..scheme.SignatureSize])
                && classic.VerifyRaw(classic.KeyType, signature[scheme.SignatureSize..], representative);
        }
    }

    private sealed class Ed25519PublicKey(byte[] key, byte[] blob) : VerifyingKey(SshAlgorithms.SshEd25519, blob)
    {
        public override int KeySizeBits => 256;

        protected override bool SupportsAlgorithm(string algorithm) => algorithm == SshAlgorithms.SshEd25519;

        protected override bool VerifyRaw(string algorithm, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> data) =>
            signature.Length == Ed25519.SignatureSize && Ed25519.Verify(key, data, signature);
    }

    private sealed class EcdsaPublicKey(string type, ECParameters parameters, int fieldSize, byte[] blob) : VerifyingKey(type, blob)
    {
        public override int KeySizeBits => fieldSize == 66 ? 521 : fieldSize * 8;

        protected override bool SupportsAlgorithm(string algorithm) => algorithm == KeyType;

        protected override bool VerifyRaw(string algorithm, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> data)
        {
            // The signature is two mpints (r, s); the framework wants fixed-width r || s.
            var reader = new SshReader(signature);
            var r = reader.ReadMpint();
            var s = reader.ReadMpint();
            if (!reader.IsEmpty || r.Length > fieldSize || s.Length > fieldSize)
            {
                return false;
            }

            Span<byte> fixedWidth = stackalloc byte[2 * fieldSize];
            fixedWidth.Clear();
            r.CopyTo(fixedWidth[(fieldSize - r.Length)..fieldSize]);
            s.CopyTo(fixedWidth[((2 * fieldSize) - s.Length)..]);

            using var ecdsa = ECDsa.Create(parameters);
            var hash = fieldSize switch
            {
                32 => HashAlgorithmName.SHA256,
                48 => HashAlgorithmName.SHA384,
                _ => HashAlgorithmName.SHA512,
            };
            return ecdsa.VerifyData(data, fixedWidth, hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
    }

    private sealed class RsaPublicKey(RSAParameters parameters, byte[] blob) : VerifyingKey("ssh-rsa", blob)
    {
        public override int KeySizeBits => (parameters.Modulus!.Length * 8) - System.Numerics.BitOperations.LeadingZeroCount((uint)parameters.Modulus[0]) + 24;

        protected override bool SupportsAlgorithm(string algorithm) => algorithm is SshAlgorithms.RsaSha2_256 or SshAlgorithms.RsaSha2_512;

        protected override bool VerifyRaw(string algorithm, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> data)
        {
            // Some implementations drop leading zero bytes from the signature; OpenSSH pads it back to the modulus length, and so do we.
            var modulusLength = parameters.Modulus!.Length;
            if (signature.Length > modulusLength)
            {
                return false;
            }

            Span<byte> padded = stackalloc byte[modulusLength];
            scoped ReadOnlySpan<byte> toVerify = signature;
            if (signature.Length < modulusLength)
            {
                padded.Clear();
                signature.CopyTo(padded[(modulusLength - signature.Length)..]);
                toVerify = padded;
            }

            // The signature must be less than the modulus (RFC 8017, RSAVP1). A value one modulus larger gives the same result, and the
            // platforms disagree on it: .NET on macOS accepted such a malleable signature where Linux and Windows refuse it (Wycheproof).
            // Both are big-endian and of the modulus's length here, so comparing the bytes compares the numbers.
            if (toVerify.SequenceCompareTo(parameters.Modulus) >= 0)
            {
                return false;
            }

            using var rsa = RSA.Create();
            rsa.ImportParameters(parameters);
            var hash = algorithm == SshAlgorithms.RsaSha2_256 ? HashAlgorithmName.SHA256 : HashAlgorithmName.SHA512;
            return rsa.VerifyData(data, toVerify, hash, RSASignaturePadding.Pkcs1);
        }
    }
}