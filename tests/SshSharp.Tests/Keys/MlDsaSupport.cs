using SshSharp.Crypto;

namespace SshSharp.Tests.Keys;

/// <summary>What the ML-DSA hybrid keys (#487) change on this platform, for the tests that go through every key type or algorithm list.</summary>
internal static class MlDsaSupport
{
    /// <summary>The hybrids' algorithm names where this platform has ML-DSA, else none: what the default lists end with.</summary>
    public static IReadOnlyList<string> OfferedNames { get; } = CompositeMlDsa.IsSupported ? ["ssh-mldsa44-ed25519", "ssh-mldsa87-p384"] : [];

    /// <summary>The key types this platform can generate.</summary>
    public static IEnumerable<SshKeyType> KeyTypes() =>
        Enum.GetValues<SshKeyType>().Where(t => CompositeMlDsa.IsSupported || t is not (SshKeyType.MlDsa44Ed25519 or SshKeyType.MlDsa87P384));

    /// <summary>Skips the test where the platform has no ML-DSA.</summary>
    public static void Require()
    {
        if (!CompositeMlDsa.IsSupported)
        {
            Skip.Test("This platform has no ML-DSA (it needs .NET 10 with OpenSSL 3.5+ or a recent Windows).");
        }
    }
}
