using SshSharp.Protocol;

namespace SshSharp;

/// <summary>
/// What a server says before anyone logs in, from <see cref="SshClient.ScanServerAsync(string, int, SshHostKeyScanOptions?, CancellationToken)"/>:
/// its identification, the algorithms it offers, what SshSharp would negotiate with it, and the host key it presented.
/// </summary>
public sealed class SshServerScan
{
    internal SshServerScan(string serverIdentification, SshServerAlgorithms offered, SshNegotiatedAlgorithms? negotiated, SshHostKey? hostKey)
    {
        ServerIdentification = serverIdentification;
        Offered = offered;
        Negotiated = negotiated;
        HostKey = hostKey;
    }

    /// <summary>
    /// The server's identification string, for example <c>SSH-2.0-OpenSSH_10.7</c>. A comment after the version is whatever the server
    /// sent: strip control characters before showing it in a terminal or logging it.
    /// </summary>
    public string ServerIdentification { get; }

    /// <summary>The algorithms the server offers, whether or not SshSharp implements them.</summary>
    public SshServerAlgorithms Offered { get; }

    /// <summary>What SshSharp negotiated with the server; null when the two have no algorithm in common for some part of the connection.</summary>
    public SshNegotiatedAlgorithms? Negotiated { get; }

    /// <summary>
    /// The host key the server presented and proved it holds, with its <see cref="SshHostKey.Certificate"/> for a host certificate; null when
    /// <see cref="Negotiated"/> is. Nothing says that the server is the one you meant to reach. For the server's other host keys, use
    /// <see cref="SshClient.ScanHostKeysAsync(string, int, SshHostKeyScanOptions?, CancellationToken)"/>.
    /// </summary>
    public SshHostKey? HostKey { get; }
}

/// <summary>
/// The algorithms a server offers, in the order it sent them (its SSH_MSG_KEXINIT, RFC 4253 section 7.1). The names are the server's own:
/// printable ASCII, but not necessarily algorithms that exist.
/// </summary>
public sealed class SshServerAlgorithms
{
    internal SshServerAlgorithms(KexInitMessage server)
    {
        KeyExchange = server.KexAlgorithms;
        HostKeys = server.ServerHostKeyAlgorithms;
        EncryptionClientToServer = server.EncryptionClientToServer;
        EncryptionServerToClient = server.EncryptionServerToClient;
        MacClientToServer = server.MacClientToServer;
        MacServerToClient = server.MacServerToClient;
        CompressionClientToServer = server.CompressionClientToServer;
        CompressionServerToClient = server.CompressionServerToClient;
    }

    /// <summary>
    /// The key exchange methods. As the server sent them, so also the markers that are no methods, such as <c>ext-info-s</c> and
    /// <c>kex-strict-s-v00@openssh.com</c>.
    /// </summary>
    public IReadOnlyList<string> KeyExchange { get; }

    /// <summary>The host key signature algorithms.</summary>
    public IReadOnlyList<string> HostKeys { get; }

    /// <summary>The ciphers for data from the client to the server.</summary>
    public IReadOnlyList<string> EncryptionClientToServer { get; }

    /// <summary>The ciphers for data from the server to the client.</summary>
    public IReadOnlyList<string> EncryptionServerToClient { get; }

    /// <summary>The MACs from the client to the server.</summary>
    public IReadOnlyList<string> MacClientToServer { get; }

    /// <summary>The MACs from the server to the client.</summary>
    public IReadOnlyList<string> MacServerToClient { get; }

    /// <summary>The compression methods from the client to the server.</summary>
    public IReadOnlyList<string> CompressionClientToServer { get; }

    /// <summary>The compression methods from the server to the client.</summary>
    public IReadOnlyList<string> CompressionServerToClient { get; }

    /// <summary>
    /// Whether the server offers a post-quantum key exchange SshSharp knows: <c>mlkem768x25519-sha256</c>, <c>sntrup761x25519-sha512</c>
    /// (also as <c>@openssh.com</c>), <c>mlkem768nistp256-sha256</c> or <c>mlkem1024nistp384-sha384</c>. It does not depend on this platform:
    /// it is true for an ML-KEM method also where SshSharp cannot use it (.NET 8, for one).
    /// </summary>
    public bool HasPostQuantumKeyExchange => KeyExchange.Any(SshAlgorithms.IsPostQuantum);

    /// <summary>Whether the server supports strict key exchange, the fix for the Terrapin attack (CVE-2023-48795).</summary>
    public bool HasStrictKeyExchange => KeyExchange.Contains(SshAlgorithms.StrictKexServer);
}
