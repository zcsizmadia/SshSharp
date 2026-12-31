namespace SshSharp;

/// <summary>A key type to generate with <see cref="SshPrivateKey.Generate"/>.</summary>
public enum SshKeyType
{
    /// <summary><c>ssh-ed25519</c>: small, fast, and the default of current OpenSSH.</summary>
    Ed25519,

    /// <summary><c>ecdsa-sha2-nistp256</c>.</summary>
    EcdsaNistp256,

    /// <summary><c>ecdsa-sha2-nistp384</c>.</summary>
    EcdsaNistp384,

    /// <summary><c>ecdsa-sha2-nistp521</c>.</summary>
    EcdsaNistp521,

    /// <summary><c>ssh-rsa</c>, signing with <c>rsa-sha2-256</c> or <c>rsa-sha2-512</c>.</summary>
    Rsa,

    /// <summary>
    /// <c>ssh-mldsa44-ed25519</c>: ML-DSA-44 and Ed25519 together, so a forger has to break both. Post-quantum; OpenSSH 10.7 and later. Needs
    /// the platform's ML-DSA: .NET 10 or later, with OpenSSL 3.5 or later or a recent Windows.
    /// </summary>
    MlDsa44Ed25519,

    /// <summary><c>ssh-mldsa87-p384</c>: ML-DSA-87 and ECDSA P-384 together, with the same requirements as <see cref="MlDsa44Ed25519"/>.</summary>
    MlDsa87P384,
}
