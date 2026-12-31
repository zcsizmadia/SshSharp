using System.Security.Cryptography;
using SshSharp.Protocol;

namespace SshSharp.Crypto;

/// <summary>
/// The parts the two ML-DSA hybrid signatures of draft-ietf-sshm-composite-sigs share (<c>ssh-mldsa44-ed25519</c>,
/// <c>ssh-mldsa87-p384</c>; the construction of RFC 10073): the message representative both halves sign, and the ML-DSA half, which is the
/// platform's (<c>System.Security.Cryptography.MLDsa</c>, .NET 10 and later with OpenSSL 3.5+ or a recent Windows). A signature is valid only when
/// both halves are.
/// </summary>
internal sealed class CompositeMlDsa
{
    /// <summary>The size of an ML-DSA private key as it is stored: its seed (FIPS 204, ML-DSA.KeyGen_internal).</summary>
    public const int SeedSize = 32;

    private static readonly byte[] Prefix = "CompositeAlgorithmSignatures2025"u8.ToArray();

    private readonly byte[] _label;

    private CompositeMlDsa(string keyType, string label, int publicKeySize, int signatureSize)
    {
        KeyType = keyType;
        _label = System.Text.Encoding.ASCII.GetBytes(label);
        PublicKeySize = publicKeySize;
        SignatureSize = signatureSize;
    }

    public static CompositeMlDsa MlDsa44Ed25519 { get; } = new(SshAlgorithms.MlDsa44Ed25519, "COMPSIG-MLDSA44-Ed25519-SHA512", 1312, 2420);

    public static CompositeMlDsa MlDsa87P384 { get; } = new(SshAlgorithms.MlDsa87P384, "COMPSIG-MLDSA87-ECDSA-P384-SHA512", 2592, 4627);

    /// <summary>Whether this platform can make and check ML-DSA signatures.</summary>
#if NET10_0_OR_GREATER
    public static bool IsSupported => MLDsa.IsSupported;
#else
    public static bool IsSupported => false;
#endif

    /// <summary>The SSH key type and signature algorithm name.</summary>
    public string KeyType { get; }

    /// <summary>The size of the ML-DSA half of a public key, which comes first.</summary>
    public int PublicKeySize { get; }

    /// <summary>The size of the ML-DSA half of a signature, which comes first.</summary>
    public int SignatureSize { get; }

    public static PlatformNotSupportedException NotSupported(string keyType) =>
        new($"{keyType} keys need the platform's ML-DSA: .NET 10 or later, with OpenSSL 3.5 or later or a recent Windows.");

    /// <summary>What both halves sign: M' = Prefix || Label || len(ctx) || ctx || SHA-512(M), with the empty context SSH uses.</summary>
    public byte[] Representative(ReadOnlySpan<byte> message)
    {
        var output = new byte[Prefix.Length + _label.Length + 1 + SHA512.HashSizeInBytes];
        Prefix.CopyTo(output, 0);
        _label.CopyTo(output, Prefix.Length);
        SHA512.HashData(message, output.AsSpan(Prefix.Length + _label.Length + 1)); // after the zero length of the context
        return output;
    }

    /// <summary>Checks the ML-DSA half over the representative, with the label as ML-DSA's context. False where the platform has no ML-DSA.</summary>
    public bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> representative, ReadOnlySpan<byte> signature)
    {
        if (!IsSupported || publicKey.Length != PublicKeySize || signature.Length != SignatureSize)
        {
            return false;
        }

#if NET10_0_OR_GREATER
        using var key = MLDsa.ImportMLDsaPublicKey(Algorithm, publicKey);
        return key.VerifyData(representative, signature, _label);
#else
        return false;
#endif
    }

#if NET10_0_OR_GREATER
    private MLDsaAlgorithm Algorithm => this == MlDsa44Ed25519 ? MLDsaAlgorithm.MLDsa44 : MLDsaAlgorithm.MLDsa87;

    public MLDsa Import(ReadOnlySpan<byte> seed) => MLDsa.ImportMLDsaPrivateSeed(Algorithm, seed);

    /// <summary>Makes the ML-DSA half over the representative (the platform signs hedged, FIPS 204's default).</summary>
    public void Sign(MLDsa key, ReadOnlySpan<byte> representative, Span<byte> signature) => key.SignData(representative, signature, _label);
#endif
}
